# frozen_string_literal: true

require "test_helper"

class Pwpush::Oidc::AccountMatcherTest < ActiveSupport::TestCase
  MFA = {amr: %w[pwd otp mfa]}.freeze

  teardown do
    Settings.reload!
  end

  def auth(email: "one@example.org", email_verified: true, raw_info: {})
    info = {}
    info[:email] = email unless email.nil?
    info[:email_verified] = email_verified unless email_verified.nil?
    OmniAuth::AuthHash.new(provider: "openid_connect", uid: "sub-1", info: info, extra: {raw_info: raw_info})
  end

  def match(...)
    Pwpush::Oidc::AccountMatcher.call(auth(...))
  end

  # Confirmable is loaded only when account emails are enabled at boot.
  def with_confirmable(&)
    User.stub(:devise_modules, User.devise_modules + [:confirmable], &)
  end

  # Linking existing accounts

  test "links an existing account when signups are disabled" do
    Settings.disable_signups = true
    user = users(:one)

    result = assert_no_difference("User.count") { match(email: user.email) }

    assert_nil result.error
    assert_equal user.id, result.user.id
  end

  test "refuses an unconfirmed existing account when signups are open" do
    Settings.disable_signups = false
    user = users(:one)

    # Without confirmable no account counts as confirmed.
    assert_equal :account_unconfirmed, match(email: user.email).error

    user.update_column(:confirmed_at, nil)
    with_confirmable do
      assert_equal :account_unconfirmed, match(email: user.email).error
    end
  end

  test "with confirmable loaded an unconfirmed account is refused even with signups disabled" do
    Settings.disable_signups = true
    user = users(:one)
    user.update_column(:confirmed_at, nil)

    with_confirmable do
      assert_equal :account_unconfirmed, match(email: user.email).error
    end
  end

  test "links a confirmed existing account when signups are open" do
    Settings.disable_signups = false
    user = users(:one)

    with_confirmable do
      result = match(email: user.email)

      assert_nil result.error
      assert_equal user.id, result.user.id
    end
  end

  test "matches the email ignoring case and surrounding whitespace" do
    Settings.disable_signups = true

    assert_equal users(:one).id, match(email: "  One@Example.ORG ").user.id
  end

  # Admins and two-factor

  test "an admin needs mfa in amr and keeps the admin flag" do
    Settings.disable_signups = true
    admin = users(:mr_admin)

    assert_equal :mfa_not_satisfied, match(email: admin.email).error
    assert_equal :mfa_not_satisfied, match(email: admin.email, raw_info: {amr: %w[pwd]}).error

    result = match(email: admin.email, raw_info: MFA)
    assert_nil result.error
    assert_equal admin.id, result.user.id
    assert result.user.reload.admin?
  end

  test "multi-factor follows RFC 8176 amr values" do
    Settings.disable_signups = true
    admin = users(:mr_admin)

    accepted = [%w[mfa], %w[hwk user], %w[swk pin], %w[pwd otp], %w[hwk pwd], %w[otp fpt]]
    accepted.each do |amr|
      assert_nil match(email: admin.email, raw_info: {amr: amr}).error, "expected #{amr} to count as multi-factor"
    end

    refused = [%w[pwd], %w[hwk], %w[otp sms], %w[pwd pin kba], [], nil]
    refused.each do |amr|
      raw_info = amr.nil? ? {} : {amr: amr}
      assert_equal :mfa_not_satisfied, match(email: admin.email, raw_info: raw_info).error, "expected #{amr.inspect} to be refused"
    end
  end

  test "a user with local two-factor needs mfa in amr" do
    Settings.disable_signups = true
    user = users(:one)
    user.update_column(:otp_required_for_login, true)

    assert_equal user.id, match(email: user.email, raw_info: MFA).user.id
    assert_equal :mfa_not_satisfied, match(email: user.email, raw_info: {amr: %w[pwd]}).error
    assert_equal :mfa_not_satisfied, match(email: user.email).error
  end

  test "require_idp_mfa makes every sign-in need mfa in amr" do
    Settings.disable_signups = true
    user = users(:one)

    assert_nil match(email: user.email).error

    Settings.oidc.require_idp_mfa = true
    assert_equal :mfa_not_satisfied, match(email: user.email).error
    assert_equal user.id, match(email: user.email, raw_info: MFA).user.id
  end

  test "require_idp_mfa refuses to create an account without mfa" do
    Settings.disable_signups = false
    Settings.oidc.require_idp_mfa = true

    result = assert_no_difference("User.count") { match(email: "new@example.com") }
    assert_equal :mfa_not_satisfied, result.error

    result = assert_difference("User.count", 1) { match(email: "new@example.com", raw_info: MFA) }
    assert_nil result.error
  end

  # Creating accounts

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

  test "refuses to create an account before the first-run admin exists" do
    Settings.disable_signups = false

    FirstRunBootCode.stub(:needed?, true) do
      result = assert_no_difference("User.count") { match(email: "first@example.com") }
      assert_equal :first_run_pending, result.error
    end
  end

  test "refuses a signup the email rule rejects" do
    Settings.disable_signups = false

    # signup_email_regexp (Devise.email_regexp) rejects a second "@".
    result = assert_no_difference("User.count") { match(email: "someone@else@example.com") }

    assert_nil result.user
    assert_equal :signup_rejected, result.error
  end

  # The email claim

  test "refuses an email that is not plain ASCII" do
    Settings.disable_signups = false

    # Cyrillic "о" in place of the Latin letter.
    result = assert_no_difference("User.count") { match(email: "\u043Ene@example.org") }
    assert_equal :email_invalid, result.error

    assert_equal :email_invalid, match(email: "one@ex\u00E4mple.org").error
  end

  test "refuses an unverified email" do
    assert_equal :email_unverified, match(email_verified: false).error
    assert_equal :email_unverified, match(email_verified: "false").error
  end

  test "a missing email_verified claim counts as unverified" do
    assert_equal :email_unverified, match(email_verified: nil).error
  end

  test "reads email_verified from the raw claims when info lacks it" do
    Settings.disable_signups = true

    result = match(email_verified: nil, raw_info: {email_verified: true})

    assert_equal users(:one).id, result.user.id
  end

  test "accepts the string true for email_verified" do
    Settings.disable_signups = true

    assert_nil match(email_verified: "true").error
  end

  test "refuses a missing or blank email" do
    assert_equal :email_missing, match(email: nil).error
    assert_equal :email_missing, match(email: "  ").error
  end
end
