# frozen_string_literal: true

require "uri"
require "password_pusher/env_or_file"

module Pwpush
  # Sign in with OpenID Connect: settings, validation and the options handed to
  # the omniauth_openid_connect strategy. See the `oidc:` block in
  # config/settings.yml.
  #
  # Every string setting goes through #to_s, because the config gem parses
  # environment values (a numeric client id arrives as an Integer).
  module Oidc
    PROVIDER = :openid_connect
    CALLBACK_PATH = "/users/auth/openid_connect/callback"
    DEFAULT_BUTTON_LABEL = "Sign in with SSO"

    class ConfigurationError < StandardError; end

    module_function

    # Off in the public gateway (it draws no user routes, see config/routes.rb)
    # and when logins are disabled. Devise modules, routes and middleware are
    # fixed at boot from this value; the callback controller also checks it on
    # every request.
    def enabled?
      boolean(setting(:enabled)) &&
        !Settings.disable_logins &&
        !ENV.key?("PWP_PUBLIC_GATEWAY")
    end

    # enforce hides the form too; admins open it with ?password=1.
    def hide_password_form?
      enabled? && (boolean(setting(:hide_password_form)) || boolean(setting(:enforce)))
    end

    # Password sign-in is refused for everyone except admins.
    def enforce?
      enabled? && boolean(setting(:enforce))
    end

    # The one answer to every password sign-in or sign-up refused under enforce.
    def enforced_message
      _("Sign in with single sign-on.")
    end

    # Every OpenID Connect sign-in needs `mfa` in the ID token's `amr` claim.
    # Admins and users with local two-factor need it regardless.
    def require_idp_mfa?
      boolean(setting(:require_idp_mfa))
    end

    def button_label
      setting(:button_label).to_s.strip.presence || DEFAULT_BUTTON_LABEL
    end

    # The provider compares the ID token's `iss` claim with this value, so it
    # must match what the provider publishes. A trailing slash is removed.
    def issuer
      setting(:issuer).to_s.strip.chomp("/")
    end

    def client_id
      setting(:client_id).to_s.strip
    end

    def client_secret
      setting(:client_secret).to_s.strip.presence ||
        PasswordPusher::EnvOrFile.read("PWP__OIDC__CLIENT_SECRET").to_s.strip.presence
    end

    def redirect_uri
      explicit = setting(:redirect_uri).to_s.strip.presence
      return explicit if explicit

      base = Settings.override_base_url.to_s.strip.chomp("/")
      base.empty? ? nil : "#{base}#{CALLBACK_PATH}"
    end

    # Raises ConfigurationError listing every problem at once. The message
    # names the environment variables and never includes the secret.
    def validate!
      problems = []

      unless https_url?(issuer)
        problems << "PWP__OIDC__ISSUER must be an https URL"
      end
      problems << "PWP__OIDC__CLIENT_ID is not set" if client_id.empty?

      secret = begin
        client_secret
      rescue PasswordPusher::EnvOrFile::Error => e
        problems << e.message
        :unreadable
      end
      if secret.nil?
        problems << "PWP__OIDC__CLIENT_SECRET (or PWP__OIDC__CLIENT_SECRET_FILE) is not set"
      end

      if local_environment?
        unless absolute_http_url?(redirect_uri)
          problems << "PWP__OIDC__REDIRECT_URI or PWP__OVERRIDE_BASE_URL must be set to an absolute http(s) URL"
        end
      elsif !https_url?(redirect_uri)
        problems << "PWP__OIDC__REDIRECT_URI or PWP__OVERRIDE_BASE_URL must be set to an https URL"
      end

      return true if problems.empty?

      raise ConfigurationError, "OpenID Connect sign-in is enabled but misconfigured: #{problems.join("; ")}"
    end

    def strategy_options
      {
        name: PROVIDER,
        issuer: issuer,
        discovery: true,
        scope: %i[openid profile email],
        response_type: "code",
        pkce: true,
        send_nonce: true,
        send_state: true,
        client_auth_method: :basic,
        uid_field: "sub",
        client_options: {
          identifier: client_id,
          secret: client_secret,
          redirect_uri: redirect_uri
        }
      }
    end

    # Plain http redirect URIs are allowed only here.
    def local_environment?
      Rails.env.development? || Rails.env.test?
    end

    def setting(key)
      oidc = Settings.respond_to?(:oidc) ? Settings.oidc : nil
      return nil if oidc.nil?

      oidc.respond_to?(key) ? oidc.public_send(key) : nil
    end

    def boolean(value)
      ActiveModel::Type::Boolean.new.cast(value) == true
    end

    def https_url?(value)
      uri = URI.parse(value.to_s)
      uri.is_a?(URI::HTTPS) && uri.host.present?
    rescue URI::InvalidURIError
      false
    end

    def absolute_http_url?(value)
      uri = URI.parse(value.to_s)
      uri.is_a?(URI::HTTP) && uri.host.present?
    rescue URI::InvalidURIError
      false
    end
  end
end
