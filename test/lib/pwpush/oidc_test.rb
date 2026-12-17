# frozen_string_literal: true

require "test_helper"
require "tempfile"

class Pwpush::OidcTest < ActiveSupport::TestCase
  teardown do
    Settings.reload!
  end

  test "enabled? is false by default in test" do
    assert_not Pwpush::Oidc.enabled?
  end

  test "enabled? follows the setting, including the string true" do
    Settings.oidc.enabled = true
    assert Pwpush::Oidc.enabled?

    Settings.oidc.enabled = "true"
    assert Pwpush::Oidc.enabled?

    Settings.oidc.enabled = "false"
    assert_not Pwpush::Oidc.enabled?
  end

  test "enabled? is false when logins are disabled" do
    Settings.oidc.enabled = true
    Settings.disable_logins = true

    assert_not Pwpush::Oidc.enabled?
  end

  test "enabled? is false in the public gateway" do
    Settings.oidc.enabled = true

    ENV.stub(:key?, ->(key) { key == "PWP_PUBLIC_GATEWAY" }) do
      assert_not Pwpush::Oidc.enabled?
    end
  end

  test "hide_password_form? needs OpenID Connect enabled" do
    Settings.oidc.hide_password_form = true
    assert_not Pwpush::Oidc.hide_password_form?

    Settings.oidc.enabled = true
    assert Pwpush::Oidc.hide_password_form?
  end

  test "enforce? needs OpenID Connect enabled and hides the password form" do
    Settings.oidc.enforce = true
    assert_not Pwpush::Oidc.enforce?
    assert_not Pwpush::Oidc.hide_password_form?

    Settings.oidc.enabled = true
    assert Pwpush::Oidc.enforce?
    assert Pwpush::Oidc.hide_password_form?
  end

  test "require_idp_mfa? follows the setting and is off by default" do
    assert_not Pwpush::Oidc.require_idp_mfa?

    Settings.oidc.require_idp_mfa = "true"
    assert Pwpush::Oidc.require_idp_mfa?
  end

  test "button_label falls back to the default when blank" do
    assert_equal "Sign in with Example SSO", Pwpush::Oidc.button_label

    Settings.oidc.button_label = "  "
    assert_equal "Sign in with SSO", Pwpush::Oidc.button_label
  end

  test "issuer drops a trailing slash" do
    Settings.oidc.issuer = "https://auth.example.com/ "
    assert_equal "https://auth.example.com", Pwpush::Oidc.issuer
  end

  test "redirect_uri prefers the explicit setting" do
    Settings.override_base_url = "https://pwpush.example.com"
    assert_equal "http://www.example.com/users/auth/openid_connect/callback", Pwpush::Oidc.redirect_uri
  end

  test "redirect_uri is derived from override_base_url" do
    Settings.oidc.redirect_uri = ""
    Settings.override_base_url = "https://pwpush.example.com"
    assert_equal "https://pwpush.example.com/users/auth/openid_connect/callback", Pwpush::Oidc.redirect_uri

    Settings.override_base_url = "https://pwpush.example.com/"
    assert_equal "https://pwpush.example.com/users/auth/openid_connect/callback", Pwpush::Oidc.redirect_uri
  end

  test "redirect_uri is nil when neither is set" do
    Settings.oidc.redirect_uri = ""
    Settings.override_base_url = nil
    assert_nil Pwpush::Oidc.redirect_uri
  end

  test "validate! passes with complete settings" do
    assert Pwpush::Oidc.validate!
  end

  test "validate! lists every problem and never the secret" do
    Settings.oidc.issuer = "http://idp.example.com"
    Settings.oidc.client_id = ""
    Settings.oidc.redirect_uri = ""
    Settings.override_base_url = nil

    error = assert_raises(Pwpush::Oidc::ConfigurationError) { Pwpush::Oidc.validate! }

    assert_includes error.message, "PWP__OIDC__ISSUER"
    assert_includes error.message, "PWP__OIDC__CLIENT_ID"
    assert_includes error.message, "PWP__OIDC__REDIRECT_URI"
    assert_not_includes error.message, "test-secret-not-real"
  end

  test "validate! requires an https redirect URI outside development and test" do
    production = ActiveSupport::EnvironmentInquirer.new("production")

    Rails.stub(:env, production) do
      error = assert_raises(Pwpush::Oidc::ConfigurationError) { Pwpush::Oidc.validate! }
      assert_includes error.message, "PWP__OIDC__REDIRECT_URI"

      Settings.oidc.redirect_uri = "https://pwpush.example.com/users/auth/openid_connect/callback"
      assert Pwpush::Oidc.validate!
    end
  end

  test "validate! rejects a blank issuer and a missing secret" do
    Settings.oidc.issuer = ""
    Settings.oidc.client_secret = ""

    ENV.stub(:[], nil) do
      error = assert_raises(Pwpush::Oidc::ConfigurationError) { Pwpush::Oidc.validate! }

      assert_includes error.message, "PWP__OIDC__ISSUER"
      assert_includes error.message, "PWP__OIDC__CLIENT_SECRET"
    end
  end

  test "client_secret is read from PWP__OIDC__CLIENT_SECRET_FILE when the setting is blank" do
    Settings.oidc.client_secret = ""

    Tempfile.create("oidc-secret") do |file|
      file.write("secret-from-file\n")
      file.flush
      env = {"PWP__OIDC__CLIENT_SECRET_FILE" => file.path}

      ENV.stub(:[], ->(key) { env[key] }) do
        assert_equal "secret-from-file", Pwpush::Oidc.client_secret
      end
    end
  end

  test "strategy_options use the code flow with PKCE and discovery" do
    Settings.oidc.client_id = 12345

    options = Pwpush::Oidc.strategy_options

    assert_equal :openid_connect, options[:name]
    assert_equal "https://idp.example.com", options[:issuer]
    assert options[:discovery]
    assert options[:pkce]
    assert_equal "code", options[:response_type]
    assert_equal :basic, options[:client_auth_method]
    assert_equal %i[openid profile email].sort, options[:scope].sort
    assert_equal "12345", options[:client_options][:identifier]
    assert_equal "test-secret-not-real", options[:client_options][:secret]
    assert_equal "http://www.example.com/users/auth/openid_connect/callback", options[:client_options][:redirect_uri]
  end
end
