# frozen_string_literal: true

# Sign in with OpenID Connect. Loads after devise.rb. See the `oidc:` block in
# config/settings.yml and lib/pwpush/oidc.rb.
require "pwpush/oidc"
require "pwpush/oidc/sanitizing_logger"

if Pwpush::Oidc.enabled?
  # A half-configured provider stops the boot instead of failing at first sign-in.
  Pwpush::Oidc.validate!

  Devise.setup do |config|
    config.omniauth Pwpush::Oidc::PROVIDER, Pwpush::Oidc.strategy_options
  end

  # Build callback URLs from the configured redirect URI, never the Host header.
  OmniAuth.config.full_host = URI.join(Pwpush::Oidc.redirect_uri, "/").to_s.chomp("/")
  # Failure lines keep the failure type only (see SanitizingLogger).
  OmniAuth.config.logger = Pwpush::Oidc::SanitizingLogger.new(Rails.logger)

  # The callback's query string carries the authorization code and state.
  Rails.application.config.filter_parameters += %i[code state id_token access_token refresh_token]
end
