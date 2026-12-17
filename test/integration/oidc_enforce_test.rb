# frozen_string_literal: true

require "test_helper"

# Sign-up and password reset under oidc.enforce. The sign-up routes and the
# controllers read Pwpush::Oidc.enforce? on each request, so these run in the
# main test process with the setting stubbed.
class OidcEnforceTest < ActionDispatch::IntegrationTest
  test "enforce sends the sign-up page to sign-in" do
    Pwpush::Oidc.stub(:enforce?, true) do
      get new_user_registration_path
    end

    assert_redirected_to new_user_session_path
    assert_equal "Sign in with single sign-on.", flash[:alert]
  end

  test "enforce refuses a password sign-up" do
    params = {user: {email: "new@example.com", password: "password12345", password_confirmation: "password12345"}}

    assert_no_difference("User.count") do
      Pwpush::Oidc.stub(:enforce?, true) do
        post user_registration_path, params: params
      end
    end

    assert_redirected_to new_user_session_path
    assert_nil session["warden.user.user.key"]
  end

  test "the sign-up page works without enforce" do
    get new_user_registration_path

    assert_response :success
  end
end

class OidcEnforcePasswordResetTest < ActiveSupport::TestCase
  def sign_in_after_reset?(user)
    controller = Users::PasswordsController.new
    controller.stub(:resource, user) { controller.send(:sign_in_after_reset_password?) }
  end

  test "a reset password does not sign in under enforce" do
    user = users(:one)

    Devise.stub(:sign_in_after_reset_password, true) do
      assert sign_in_after_reset?(user)

      Pwpush::Oidc.stub(:enforce?, true) do
        assert_not sign_in_after_reset?(user)
        assert_not sign_in_after_reset?(users(:mr_admin))
      end
    end
  end
end
