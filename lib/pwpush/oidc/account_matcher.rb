# frozen_string_literal: true

module Pwpush
  module Oidc
    # Finds (or, when signups are allowed, creates) the account for an
    # OpenID Connect sign-in. Accounts match on the provider's verified email.
    # The admin flag is never set or changed here.
    #
    # An existing account is linked only when it confirmed its email address
    # (confirmable loaded) or, without confirmable, when signups are disabled
    # (accounts exist only because an admin made them). Otherwise anyone who registered an address
    # they do not own could be signed in by its real owner's provider, or the
    # other way round.
    module AccountMatcher
      # error is nil on success, else one of :email_missing, :email_invalid,
      # :email_unverified, :unknown_account, :first_run_pending,
      # :signup_rejected, :account_unconfirmed, :mfa_not_satisfied.
      Result = Data.define(:user, :error)

      VERIFIED_VALUES = [true, "true"].freeze

      # RFC 8176 authentication method reference values by factor kind.
      # "pin" and "user" also stand for the user verification of a key proof
      # (hwk, swk), which makes a passkey count as two factors.
      AMR_FACTOR_KINDS = {
        knowledge: %w[pwd pin kba],
        possession: %w[otp hwk swk sms tel sc],
        inherence: %w[fpt face iris retina vbm user]
      }.freeze
      KEY_PROOFS = %w[hwk swk].freeze
      USER_VERIFICATION = %w[user pin fpt face iris retina vbm].freeze

      module_function

      # auth is request.env["omniauth.auth"] (an OmniAuth::AuthHash).
      def call(auth)
        info = auth&.info || {}
        raw = auth&.extra&.raw_info || {}

        email = info["email"].to_s.strip
        return refuse(:email_missing) if email.empty?
        # Refused, never folded: lookalike characters must not reach an account.
        return refuse(:email_invalid) unless email.ascii_only?
        return refuse(:email_unverified) unless email_verified?(info, raw)

        email = email.downcase
        mfa = mfa_reported?(raw)
        user = User.find_for_authentication(email: email)

        if user.nil?
          return refuse(:unknown_account) if Settings.disable_signups
          # The first account is the admin, made through the first-run page.
          return refuse(:first_run_pending) if FirstRunBootCode.needed?
          return refuse(:mfa_not_satisfied) if Pwpush::Oidc.require_idp_mfa? && !mfa

          user = User.new(email: email, password: Devise.friendly_token(32))
          # The provider has verified the address.
          user.skip_confirmation! if user.respond_to?(:skip_confirmation!)
          return refuse(:signup_rejected) unless user.save

          return Result.new(user: user, error: nil)
        end

        return refuse(:account_unconfirmed) unless linkable?(user)
        return refuse(:mfa_not_satisfied) if mfa_required?(user) && !mfa

        Result.new(user: user, error: nil)
      end

      def refuse(error)
        Result.new(user: nil, error: error)
      end

      # With confirmable loaded, only a confirmed account links, even with
      # signups disabled. Without it, only signups disabled vouches for accounts.
      def linkable?(user)
        if user.class.devise_modules.include?(:confirmable)
          user.confirmed_at.present?
        else
          Settings.disable_signups
        end
      end

      def mfa_required?(user)
        user.admin? || user.otp_required_for_login? || Pwpush::Oidc.require_idp_mfa?
      end

      # A missing email_verified claim counts as unverified.
      def email_verified?(info, raw)
        value = info["email_verified"]
        value = raw["email_verified"] if value.nil?
        VERIFIED_VALUES.include?(value)
      end

      # Multi-factor per RFC 8176: "mfa", a key proof with user verification,
      # or methods from two different factor kinds.
      def mfa_reported?(raw)
        amr = amr_values(raw)
        return true if amr.include?("mfa")
        return true if amr.intersect?(KEY_PROOFS) && amr.intersect?(USER_VERIFICATION)

        AMR_FACTOR_KINDS.count { |_kind, values| amr.intersect?(values) } >= 2
      end

      def amr_values(raw)
        Array(raw["amr"]).map(&:to_s)
      end
    end
  end
end
