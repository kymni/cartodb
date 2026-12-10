# vps: open sign-up is replaced by "request access". Requests are stored in Redis (users metadata db);
# the admin reviews them with `bundle exec rake carto:access_requests:list` and creates accounts by hand.
class RequestAccessController < ActionController::Base
  protect_from_forgery with: :exception
  layout false

  REDIS_KEY = 'vps:access_requests'.freeze
  MAX_STORED = 500
  PER_IP_LIMIT = 5        # requests ...
  PER_IP_WINDOW = 3600    # ... per hour, per client IP
  FIELDS = { name: 100, email: 254, organisation: 120, reason: 1000 }.freeze

  before_action :security_headers

  def new
    @values = {}
  end

  def create
    @values = FIELDS.map { |field, max| [field, params[field].to_s.strip[0, max]] }.to_h
    @error = validation_error
    return render(:new, status: 422) if @error

    if throttled?
      @error = 'Too many requests from your network. Please try again later.'
      return render(:new, status: 429)
    end

    record = @values.merge(ip: request.remote_ip, user_agent: request.user_agent.to_s[0, 200],
                           at: Time.now.utc.iso8601)
    $users_metadata.lpush(REDIS_KEY, record.to_json)
    $users_metadata.ltrim(REDIS_KEY, 0, MAX_STORED - 1)
    Rails.logger.info("vps access request received from #{request.remote_ip}")
    render :sent
  end

  private

  def validation_error
    return 'Please enter your name.' if @values[:name].blank?
    return 'Please enter a valid email address.' unless @values[:email] =~ /\A[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+\z/
    return 'Please say briefly what you would use it for.' if @values[:reason].blank?
    return 'Please remove links from the form.' if @values.values.any? { |v| v =~ %r{https?://}i }
    nil
  end

  def throttled?
    key = "vps:access_requests:ip:#{request.remote_ip}"
    count = $users_metadata.incr(key)
    $users_metadata.expire(key, PER_IP_WINDOW) if count == 1
    count > PER_IP_LIMIT
  end

  def security_headers
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
  end
end
