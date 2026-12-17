# frozen_string_literal: true

module Pwpush
  module Oidc
    # The logger handed to OmniAuth. OmniAuth logs a failure as
    # "Authentication failure! <type>: <exception class>, <exception message>",
    # and the message can carry the provider's error_description, which comes
    # from the callback URL and so from whoever sent the browser there. Only
    # the failure type and the exception class are kept, control characters
    # are replaced and the line is capped.
    class SanitizingLogger
      LEVELS = %i[debug info warn error fatal unknown].freeze
      FAILURE = /\A(\([\w-]+\) Authentication failure! \w+)(?:: ([\w:]+),)?/
      MAX_LENGTH = 200

      def self.sanitize(message)
        text = message.to_s.scrub("?")
        if (match = FAILURE.match(text))
          text = match[2] ? "#{match[1]}: #{match[2]}" : match[1]
        end
        text.gsub(/[^\x20-\x7e]/, "?")[0, MAX_LENGTH]
      end

      # Only the failure type: a short symbol-like string.
      def self.failure_type(value)
        value.to_s.scrub("").gsub(/[^A-Za-z0-9_]/, "")[0, 64].presence || "unknown"
      end

      def initialize(logger)
        @logger = logger
      end

      LEVELS.each do |level|
        define_method(level) do |message = nil, &block|
          message = block.call if message.nil? && block
          @logger.public_send(level, self.class.sanitize(message))
        end
      end
    end
  end
end
