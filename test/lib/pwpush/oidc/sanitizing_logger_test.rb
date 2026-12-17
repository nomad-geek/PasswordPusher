# frozen_string_literal: true

require "test_helper"
require "pwpush/oidc/sanitizing_logger"

class Pwpush::Oidc::SanitizingLoggerTest < ActiveSupport::TestCase
  Sanitizer = Pwpush::Oidc::SanitizingLogger

  test "a failure line keeps the failure type and exception class only" do
    line = "(openid_connect) Authentication failure! invalid_credentials: " \
      "OmniAuth::Strategies::OAuth2::CallbackError, access_denied | <script>attacker text</script>"

    assert_equal "(openid_connect) Authentication failure! invalid_credentials: " \
      "OmniAuth::Strategies::OAuth2::CallbackError", Sanitizer.sanitize(line)
  end

  test "a failure line without an exception is kept" do
    line = "(openid_connect) Authentication failure! csrf_detected encountered."

    assert_equal "(openid_connect) Authentication failure! csrf_detected", Sanitizer.sanitize(line)
  end

  test "other lines lose control characters and are capped" do
    assert_equal "(openid_connect) Callback phase initiated.", Sanitizer.sanitize("(openid_connect) Callback phase initiated.")
    assert_equal "a?b?c", Sanitizer.sanitize("a\nb\u00E4c")
    assert_equal Sanitizer::MAX_LENGTH, Sanitizer.sanitize("x" * 500).length
  end

  test "failure_type keeps a short symbol-like string" do
    assert_equal "invalid_credentials", Sanitizer.failure_type(:invalid_credentials)
    assert_equal "csrf_detectedscript", Sanitizer.failure_type("csrf_detected\n<script>")
    assert_equal "unknown", Sanitizer.failure_type(nil)
  end

  test "passes the sanitized line to the wrapped logger" do
    io = StringIO.new
    logger = Sanitizer.new(::Logger.new(io))

    logger.error("(openid_connect) Authentication failure! invalid_credentials: RuntimeError, secret detail")

    assert_includes io.string, "invalid_credentials: RuntimeError"
    assert_not_includes io.string, "secret detail"
  end
end
