# frozen_string_literal: true

require "test_helper"

# With OpenID Connect off (the test default), the sign-in page has no SSO
# button and the OmniAuth endpoints do not exist.
class OidcDisabledTest < ActionDispatch::IntegrationTest
  test "the User model is not omniauthable" do
    assert_not_includes User.devise_modules, :omniauthable
  end

  test "the sign-in page shows the password form and no SSO button" do
    get new_user_session_path

    assert_response :success
    assert_select "input[name='user[password]']"
    assert_select "form[action='/users/auth/openid_connect']", count: 0
    assert_not_includes response.body, "Sign in with Example SSO"
  end

  test "the request phase does not exist" do
    post "/users/auth/openid_connect"

    assert_response :not_found
  end

  test "the callback does not exist" do
    get "/users/auth/openid_connect/callback", params: {code: "x", state: "y"}

    assert_response :not_found
  end
end
