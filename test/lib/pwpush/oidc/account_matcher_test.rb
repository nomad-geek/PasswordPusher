# frozen_string_literal: true

require "test_helper"

class Pwpush::Oidc::AccountMatcherTest < ActiveSupport::TestCase
  teardown do
    Settings.reload!
  end

  def auth(email: "admin@example.org", email_verified: true, raw_info: {})
    info = {}
    info[:email] = email unless email.nil?
    info[:email_verified] = email_verified unless email_verified.nil?
    OmniAuth::AuthHash.new(provider: "openid_connect", uid: "sub-1", info: info, extra: {raw_info: raw_info})
  end

  def match(...)
    Pwpush::Oidc::AccountMatcher.call(auth(...))
  end

  test "signs in the existing admin by verified email without changing it" do
    admin = users(:mr_admin)

    result = assert_no_difference("User.count") { match }

    assert_nil result.error
    assert_equal admin.id, result.user.id
    assert result.user.reload.admin?
  end

  test "matches the email ignoring case and surrounding whitespace" do
    result = match(email: "  Admin@Example.ORG ")

    assert_equal users(:mr_admin).id, result.user.id
  end

  test "refuses an unknown email when signups are disabled" do
    Settings.disable_signups = true

    result = assert_no_difference("User.count") { match(email: "nobody@example.com") }

    assert_nil result.user
    assert_equal :unknown_account, result.error
  end

  test "creates an ordinary account for an unknown email when signups are allowed" do
    Settings.disable_signups = false

    result = assert_difference("User.count", 1) { match(email: "New.Person@Example.com") }

    assert_nil result.error
    assert result.user.persisted?
    assert_equal "new.person@example.com", result.user.email
    assert_not result.user.admin?
  end

  test "refuses a signup the email rule rejects" do
    Settings.disable_signups = false

    # signup_email_regexp (Devise.email_regexp) rejects a second "@".
    result = assert_no_difference("User.count") { match(email: "someone@else@example.com") }

    assert_nil result.user
    assert_equal :signup_rejected, result.error
  end

  test "refuses an unverified email" do
    assert_equal :email_unverified, match(email_verified: false).error
    assert_equal :email_unverified, match(email_verified: "false").error
  end

  test "a missing email_verified claim counts as unverified" do
    assert_equal :email_unverified, match(email_verified: nil).error
  end

  test "reads email_verified from the raw claims when info lacks it" do
    result = match(email_verified: nil, raw_info: {email_verified: true})

    assert_equal users(:mr_admin).id, result.user.id
  end

  test "accepts the string true for email_verified" do
    assert_nil match(email_verified: "true").error
  end

  test "refuses a missing or blank email" do
    assert_equal :email_missing, match(email: nil).error
    assert_equal :email_missing, match(email: "  ").error
  end

  test "a user with local two-factor needs mfa in amr" do
    user = users(:one)
    user.update_column(:otp_required_for_login, true)

    assert_equal user.id, match(email: user.email, raw_info: {amr: %w[pwd otp mfa]}).user.id
    assert_equal :mfa_not_satisfied, match(email: user.email, raw_info: {amr: %w[pwd]}).error
    assert_equal :mfa_not_satisfied, match(email: user.email).error
  end
end
