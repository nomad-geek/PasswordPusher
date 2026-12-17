# frozen_string_literal: true

# Sign in with OpenID Connect (see lib/pwpush/oidc.rb). Routes exist only when
# the User model is omniauthable, which Pwpush::Oidc.enabled? decides at boot.
class Users::OmniauthCallbacksController < Devise::OmniauthCallbacksController
  layout "login"
  before_action :reject_when_oidc_disabled

  def openid_connect
    # Never leave a half-finished password + two-factor sign-in behind.
    session.delete(:otp_user_id)
    session.delete(:remember_me)

    result = Pwpush::Oidc::AccountMatcher.call(request.env["omniauth.auth"])
    if result.user
      flash[:notice] = I18n.t("devise.sessions.signed_in")
      sign_in_and_redirect result.user, event: :authentication
    else
      Rails.logger.warn("OpenID Connect sign-in refused: #{result.error}#{amr_log_suffix(result.error)}")
      redirect_to new_user_session_path, alert: refusal_message(result.error)
    end
  end

  def failure
    # The failure type only: never the auth hash, which holds tokens, nor the
    # provider's error_description, which arrives in the callback URL.
    type = Pwpush::Oidc::SanitizingLogger.failure_type(request.env["omniauth.error.type"])
    Rails.logger.warn("OpenID Connect sign-in failed: #{type}")
    redirect_to new_user_session_path, alert: _("Single sign-on failed. Please try again.")
  end

  private

  def reject_when_oidc_disabled
    head :not_found unless Pwpush::Oidc.enabled?
  end

  # The provider's amr values are not secret; logging them shows why a
  # sign-in did not count as multi-factor. Each is cut to a short token.
  def amr_log_suffix(error)
    return "" unless error == :mfa_not_satisfied

    raw = request.env["omniauth.auth"]&.extra&.raw_info || {}
    values = Pwpush::Oidc::AccountMatcher.amr_values(raw).first(10).map do |value|
      Pwpush::Oidc::SanitizingLogger.failure_type(value)[0, 16]
    end
    " (amr: #{values.empty? ? "none" : values.join(",")})"
  end

  def refusal_message(error)
    case error
    when :unknown_account, :signup_rejected, :first_run_pending
      _("There is no account for that email address.")
    when :email_missing, :email_invalid, :email_unverified
      _("Your identity provider did not supply a verified email address.")
    when :account_unconfirmed
      _("Single sign-on cannot be used with this account until its email address is confirmed. Ask an administrator.")
    when :mfa_not_satisfied
      _("This account requires two-factor authentication at your identity provider.")
    else
      _("Single sign-on failed. Please try again.")
    end
  end
end
