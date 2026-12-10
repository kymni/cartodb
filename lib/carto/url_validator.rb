require 'uri'
require 'resolv'
require 'ipaddr'

module Carto
  module UrlValidator
    DEFAULT_URL_VALID_PORTS = [21, 80, 443].freeze

    class InvalidUrlError < StandardError
      def initialize(url)
        super "Invalid URL, cannot connect dataset: #{url}"
      end
    end

    def validate_url!(str, valid_ports = DEFAULT_URL_VALID_PORTS)
      raise InvalidUrlError, str unless valid_url?(str, valid_ports)
    end

    private

    def valid_url?(str, valid_ports)
      uri = URI.parse(str)

      (uri.is_a?(URI::HTTP) || uri.is_a?(URI::FTP)) &&
        valid_ports.include?(uri.port) &&
        !blacklisted_ip?(uri)
    rescue URI::InvalidURIError
      return false
    end

    # vps: loopback, private, link-local, CGNAT, multicast and reserved ranges are always refused,
    # on top of any configured importer.blacklisted_ip_addr. Every address the name resolves to is
    # checked, and a name that does not resolve is refused (fail closed).
    ALWAYS_BLOCKED_RANGES = %w(
      0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24
      192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
      ::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 100::/64 2001:db8::/32 fc00::/7 fe80::/10 ff00::/8
    ).map { |range| IPAddr.new(range) }.freeze

    def blacklisted_ip?(uri)
      host = uri.host.to_s.sub(/\A\[(.*)\]\z/, '\\1')
      return true if host.empty?

      addresses = begin
        [IPAddr.new(host)]
      rescue IPAddr::Error
        Resolv.getaddresses(host).map { |ip| IPAddr.new(ip) }
      end
      return true if addresses.empty?

      ranges = ALWAYS_BLOCKED_RANGES + blacklisted_ip_ranges
      addresses.map { |ip| ip.ipv4_mapped? ? ip.native : ip }.any? do |ip|
        # same family only: Ruby's IPAddr#include? maps IPv4 into ::ffff:0:0/96 otherwise
        ranges.any? { |range| range.family == ip.family && range.include?(ip) }
      end
    rescue IPAddr::Error, Resolv::ResolvError, Resolv::ResolvTimeout
      true
    end

    def blacklisted_ip_ranges
      @blacklisted_ip_ranges ||= (::Cartodb.get_config(:importer, 'blacklisted_ip_addr') || [])
        .map { |ip| IPAddr.new(ip) }
    end
  end
end
