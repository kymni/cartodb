module Carto::PasswordRateLimit
  LOGIN_NOT_RATE_LIMITED = -1

  def rate_limit_password_key
    "limits:password:#{username}"
  end

  def password_rate_limit_configured?
    @max_burst ||= Cartodb.get_config(:passwords, 'rate_limit', 'max_burst')
    @count ||= Cartodb.get_config(:passwords, 'rate_limit', 'count')
    @period ||= Cartodb.get_config(:passwords, 'rate_limit', 'period')

    [@max_burst, @count, @period].all?(&:present?)
  end

  def password_login_attempt
    return LOGIN_NOT_RATE_LIMITED unless password_rate_limit_configured?

    # vps: stock Redis has no redis-cell (CL.THROTTLE), so use a fixed window: at most max_burst attempts
    # per `period` seconds; returns the seconds to wait, or LOGIN_NOT_RATE_LIMITED.
    key = rate_limit_password_key
    attempts = $users_metadata.incr(key)
    $users_metadata.expire(key, @period.to_i) if attempts == 1
    return LOGIN_NOT_RATE_LIMITED if attempts <= @max_burst.to_i

    ttl = $users_metadata.ttl(key)
    ttl.positive? ? ttl : @period.to_i
  end

  def reset_password_rate_limit
    $users_metadata.DEL rate_limit_password_key if password_rate_limit_configured?
  end
end
