# frozen_string_literal: true

module Pwpush
  module Oidc
    # Finds (or, when signups are allowed, creates) the account for an
    # OpenID Connect sign-in. Accounts match on the provider's verified email.
    # The admin flag is never set or changed here.
    module AccountMatcher
      # error is nil on success, else one of :email_missing, :email_unverified,
      # :unknown_account, :signup_rejected, :mfa_not_satisfied.
      Result = Data.define(:user, :error)

      VERIFIED_VALUES = [true, "true"].freeze

      module_function

      # auth is request.env["omniauth.auth"] (an OmniAuth::AuthHash).
      def call(auth)
        info = auth&.info || {}
        raw = auth&.extra&.raw_info || {}

        email = info["email"].to_s.strip.downcase
        return Result.new(user: nil, error: :email_missing) if email.empty?
        return Result.new(user: nil, error: :email_unverified) unless email_verified?(info, raw)

        user = User.find_for_authentication(email: email)
        if user.nil?
          return Result.new(user: nil, error: :unknown_account) if Settings.disable_signups

          user = User.new(email: email, password: Devise.friendly_token(32))
          # The provider has verified the address.
          user.skip_confirmation! if user.respond_to?(:skip_confirmation!)
          return Result.new(user: nil, error: :signup_rejected) unless user.save
        end

        if user.otp_required_for_login? && !mfa_reported?(raw)
          return Result.new(user: nil, error: :mfa_not_satisfied)
        end

        Result.new(user: user, error: nil)
      end

      # A missing email_verified claim counts as unverified.
      def email_verified?(info, raw)
        value = info["email_verified"]
        value = raw["email_verified"] if value.nil?
        VERIFIED_VALUES.include?(value)
      end

      def mfa_reported?(raw)
        Array(raw["amr"]).map(&:to_s).include?("mfa")
      end
    end
  end
end
