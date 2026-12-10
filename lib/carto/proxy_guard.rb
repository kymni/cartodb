require 'rack/utils'

module Carto
  # vps hardening helpers.
  # Carto runs in a container behind Apache; Apache (mod_proxy) always adds X-Forwarded-For, so a request
  # without it can only have come from inside the pod (docker compose exec, or Postgres's extension callbacks).
  module ProxyGuard
    def self.via_proxy?(request)
      request.headers['X-Forwarded-For'].present? || request.headers['X-Forwarded-Host'].present? ||
        request.headers['X-Forwarded-Server'].present?
    end

    def self.secure_equal?(given, expected)
      return false if given.blank? || expected.blank?

      # compare digests so length differences don't leak through timing either
      Rack::Utils.secure_compare(Digest::SHA256.hexdigest(given.to_s), Digest::SHA256.hexdigest(expected.to_s))
    end

    # Imports and sync tables that make the server fetch from a URL or connect to another database.
    def self.remote_sources_enabled?
      Cartodb.get_config(:importer, 'remote_sources_enabled') == true
    end

    def self.password_resets_enabled?
      Cartodb.get_config(:mailer, 'address').present?
    end
  end
end
