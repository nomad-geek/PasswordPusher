# frozen_string_literal: true

require "test_helper"
require "open3"

# Sign in with OpenID Connect, end to end through the OmniAuth middleware.
#
# OpenID Connect is switched on when the app boots (Devise modules, routes,
# middleware), so it can't be turned on inside a normal test run. When it is
# off, a single test re-runs this file in a child process with it on, against
# a database file of its own:
#
#   PWP__OIDC__ENABLED=true bin/rails test test/integration/oidc_sign_in_test.rb
class OidcSignInTest < ActionDispatch::IntegrationTest
  OIDC_ENABLED = Pwpush::Oidc.enabled?

  if OIDC_ENABLED
    IDP = "https://idp.example.com"
    AUTHORIZE_URL = "#{IDP}/api/oidc/authorization"
    REQUEST_PATH = "/users/auth/openid_connect"
    CALLBACK_PATH = "/users/auth/openid_connect/callback"

    DiscoveryConfig = Struct.new(:issuer, :authorization_endpoint, :token_endpoint, :userinfo_endpoint, :jwks_uri, keyword_init: true)
    DISCOVERY = DiscoveryConfig.new(
      issuer: IDP,
      authorization_endpoint: AUTHORIZE_URL,
      token_endpoint: "#{IDP}/api/oidc/token",
      userinfo_endpoint: "#{IDP}/api/oidc/userinfo",
      jwks_uri: "#{IDP}/jwks.json"
    )

    setup do
      @forgery_protection = ActionController::Base.allow_forgery_protection
      OmniAuth.config.test_mode = false
    end

    teardown do
      ActionController::Base.allow_forgery_protection = @forgery_protection
      OmniAuth.config.test_mode = false
      OmniAuth.config.mock_auth[:openid_connect] = nil
      Settings.reload!
    end

    def stub_discovery(config = DISCOVERY, &)
      OpenIDConnect::Discovery::Provider::Config.stub(:discover!, config, &)
    end

    def mock_sign_in(auth)
      OmniAuth.config.test_mode = true
      OmniAuth.config.mock_auth[:openid_connect] = auth
      post REQUEST_PATH
      assert_redirected_to "http://www.example.com#{CALLBACK_PATH}"
      follow_redirect!
    end

    def auth_for(email:, email_verified: true, amr: %w[pwd mfa])
      info = {email_verified: email_verified}
      info[:email] = email if email
      OmniAuth::AuthHash.new(provider: "openid_connect", uid: "sub-1", info: info, extra: {raw_info: {amr: amr}})
    end

    def signed_in_user_id
      session["warden.user.user.key"]&.first&.first
    end

    def assert_refused(alert)
      assert_redirected_to new_user_session_path
      assert_equal alert, flash[:alert]
      assert_nil signed_in_user_id
      assert_nil session[:otp_user_id]
    end

    def assert_not_sent_to_idp
      assert_not response.location.to_s.start_with?(IDP), "expected no redirect to the provider, got #{response.location}"
    end

    test "the User model is omniauthable with the openid_connect provider" do
      assert_includes User.devise_modules, :omniauthable
      assert_equal [:openid_connect], User.omniauth_providers
    end

    test "the sign-in page shows the SSO button and the password form" do
      get new_user_session_path

      assert_response :success
      assert_select "form[action='#{REQUEST_PATH}'][method='post'] button", text: "Sign in with Example SSO"
      assert_select "input[name='user[password]']"
    end

    test "hide_password_form hides the password form unless asked for it" do
      Settings.oidc.hide_password_form = true

      get new_user_session_path
      assert_select "form[action='#{REQUEST_PATH}'] button", text: "Sign in with Example SSO"
      assert_select "input[name='user[password]']", count: 0

      get new_user_session_path, params: {password: 1}
      assert_select "input[name='user[password]']"

      user = users(:one)
      post user_session_path, params: {user: {email: user.email, password: "password12345"}}
      assert_equal user.id, signed_in_user_id
    end

    test "the request phase redirects to the provider with PKCE, state and nonce" do
      stub_discovery { post REQUEST_PATH }

      assert_response :redirect
      assert response.location.start_with?("#{AUTHORIZE_URL}?"), response.location
      query = Rack::Utils.parse_query(URI.parse(response.location).query)

      assert_equal "code", query["response_type"]
      assert_equal "pwpush-test", query["client_id"]
      assert_equal "http://www.example.com#{CALLBACK_PATH}", query["redirect_uri"]
      assert_equal %w[email openid profile], query["scope"].split.sort
      assert query["state"].present?
      assert query["nonce"].present?
      assert query["code_challenge"].present?
      assert_equal "S256", query["code_challenge_method"]

      assert_equal query["state"], session["omniauth.state"]
      assert_equal query["nonce"], session["omniauth.nonce"]
      assert session["omniauth.pkce.verifier"].present?
    end

    test "a GET to the request path does not start a sign-in" do
      stub_discovery { get REQUEST_PATH }

      assert_response :not_found
      assert_not_sent_to_idp
    end

    test "the request phase refuses a POST without a CSRF token" do
      ActionController::Base.allow_forgery_protection = true

      stub_discovery { post REQUEST_PATH }

      assert_not_sent_to_idp
      assert_refused "Single sign-on failed. Please try again."
    end

    test "the request phase accepts a POST with the sign-in page's CSRF token" do
      ActionController::Base.allow_forgery_protection = true

      get new_user_session_path
      token = css_select("form[action='#{REQUEST_PATH}'] input[name='authenticity_token']").first&.[]("value")
      assert token.present?

      stub_discovery { post REQUEST_PATH, params: {authenticity_token: token} }

      assert response.location.start_with?(AUTHORIZE_URL), response.location
    end

    test "the callback refuses a state that does not match the session" do
      stub_discovery do
        post REQUEST_PATH
        get CALLBACK_PATH, params: {code: "x", state: "wrong"}
      end

      assert_refused "Single sign-on failed. Please try again."
    end

    test "the callback refuses a sign-in that was never started" do
      stub_discovery { get CALLBACK_PATH, params: {code: "x"} }

      assert_refused "Single sign-on failed. Please try again."
    end

    test "the callback refuses a provider error" do
      stub_discovery do
        post REQUEST_PATH
        state = session["omniauth.state"]
        get CALLBACK_PATH, params: {error: "access_denied", state: state}
      end

      assert_refused "Single sign-on failed. Please try again."
    end

    test "an unreachable provider sends the user back to sign-in" do
      unreachable = ->(*) { raise Faraday::ConnectionFailed, "down" }

      OpenIDConnect::Discovery::Provider::Config.stub(:discover!, unreachable) { post REQUEST_PATH }

      assert_refused "Single sign-on failed. Please try again."
    end

    test "signs in the existing admin by verified email" do
      Settings.disable_signups = true
      admin = users(:mr_admin)

      assert_no_difference("User.count") do
        mock_sign_in(auth_for(email: "admin@example.org"))
      end

      assert_response :redirect
      assert_equal admin.id, signed_in_user_id
      assert admin.reload.admin?

      get edit_user_registration_path
      assert_response :success
    end

    test "refuses an unknown email when signups are disabled" do
      Settings.disable_signups = true

      assert_no_difference("User.count") do
        mock_sign_in(auth_for(email: "nobody@example.com"))
      end

      assert_refused "There is no account for that email address."
    end

    test "refuses an unverified email" do
      mock_sign_in(auth_for(email: "admin@example.org", email_verified: false))

      assert_refused "Your identity provider did not supply a verified email address."
    end

    test "refuses a missing email" do
      mock_sign_in(auth_for(email: nil))

      assert_refused "Your identity provider did not supply a verified email address."
    end

    test "a refused sign-in clears a half-finished password and two-factor sign-in" do
      Settings.disable_signups = true
      user = users(:one)
      user.update_column(:otp_required_for_login, true)
      post user_session_path, params: {user: {email: user.email, password: "password12345"}}
      assert_equal user.id, session[:otp_user_id]

      mock_sign_in(auth_for(email: user.email, amr: %w[pwd]))

      assert_refused "This account requires two-factor authentication at your identity provider."
    end

    test "refuses an existing account whose email is unconfirmed while signups are open" do
      Settings.disable_signups = false

      # Confirmable is not loaded in test, so no account counts as confirmed.
      mock_sign_in(auth_for(email: users(:one).email))

      assert_refused "Single sign-on cannot be used with this account until its email address is confirmed. Ask an administrator."
    end

    test "enforce hides the password form and lets only admins with local two-factor use a password" do
      Settings.oidc.enforce = true

      get new_user_session_path
      assert_select "input[name='user[password]']", count: 0

      user = users(:one)
      post user_session_path, params: {user: {email: user.email, password: "password12345"}}
      assert_redirected_to new_user_session_path
      assert_equal "Sign in with single sign-on.", flash[:alert]
      assert_nil signed_in_user_id

      post user_session_path, params: {user: {email: "nobody@example.com", password: "password12345"}}
      assert_equal "Sign in with single sign-on.", flash[:alert]

      admin = users(:mr_admin)
      admin.update_column(:encrypted_password, Devise::Encryptor.digest(User, "password12345"))
      get new_user_session_path, params: {password: 1}
      assert_select "input[name='user[password]']"

      # An admin without local two-factor gets the same answer as everyone else.
      post user_session_path, params: {user: {email: admin.email, password: "password12345"}}
      assert_equal "Sign in with single sign-on.", flash[:alert]
      assert_nil signed_in_user_id

      admin.update_column(:otp_required_for_login, true)

      # A wrong password gets the same answer too.
      post user_session_path, params: {user: {email: admin.email, password: "wrong-password"}}
      assert_equal "Sign in with single sign-on.", flash[:alert]
      assert_nil session[:otp_user_id]

      # The right password moves on to the two-factor step.
      post user_session_path, params: {user: {email: admin.email, password: "password12345"}}
      assert_response :unprocessable_content
      assert_equal admin.id, session[:otp_user_id]
      assert_nil signed_in_user_id
    end

    test "the callback parameters are filtered from logs" do
      filter = ActiveSupport::ParameterFilter.new(Rails.application.config.filter_parameters)
      params = {"code" => "abc", "state" => "xyz", "id_token" => "t", "access_token" => "t", "refresh_token" => "t"}

      assert_equal params.keys.index_with("[FILTERED]"), filter.filter(params)
    end

    test "a sign-in with a passkey counts as multi-factor, a refusal logs the amr values" do
      Settings.disable_signups = true
      admin = users(:mr_admin)

      mock_sign_in(auth_for(email: admin.email, amr: %w[hwk user]))
      assert_equal admin.id, signed_in_user_id

      delete destroy_user_session_path
      log = StringIO.new
      logger = Rails.logger
      Rails.logger = ActiveSupport::Logger.new(log)
      begin
        mock_sign_in(auth_for(email: admin.email, amr: %w[pwd]))
      ensure
        Rails.logger = logger
      end

      assert_refused "This account requires two-factor authentication at your identity provider."
      assert_includes log.string, "OpenID Connect sign-in refused: mfa_not_satisfied (amr: pwd)"
    end

    test "the callback is gone once logins are disabled" do
      Settings.disable_logins = true
      OmniAuth.config.test_mode = true
      OmniAuth.config.mock_auth[:openid_connect] = auth_for(email: "admin@example.org")

      get CALLBACK_PATH

      assert_response :not_found
      assert_nil signed_in_user_id
    end

    test "a failed provider response sends the user back to sign-in" do
      mock_sign_in(:invalid_credentials)

      assert_refused "Single sign-on failed. Please try again."
    end
  else
    test "OpenID Connect sign-in works with the feature enabled" do
      database = Rails.root.join("storage/db/test-oidc.sqlite3").to_s
      env = {"PWP__OIDC__ENABLED" => "true", "DATABASE_URL" => "sqlite3:#{database}"}

      output, status = Open3.capture2e(env, "bin/rails", "db:test:prepare", chdir: Rails.root.to_s)
      assert status.success?, output

      output, status = Open3.capture2e(env, "bin/rails", "test", __FILE__, chdir: Rails.root.to_s)
      assert status.success?, output
      assert_match(/22 runs, \d+ assertions, 0 failures, 0 errors, 0 skips/, output)
    end
  end
end
