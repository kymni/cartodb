namespace :carto do
  namespace :access_requests do
    desc 'vps: list pending access requests (newest first)'
    task list: :environment do
      $users_metadata.lrange(RequestAccessController::REDIS_KEY, 0, -1).each_with_index do |raw, i|
        r = JSON.parse(raw)
        puts "##{i}  #{r['at']}  #{r['name']} <#{r['email']}>  #{r['organisation']}  (ip #{r['ip']})"
        puts "     #{r['reason'].to_s.gsub(/\s+/, ' ')}"
      end
    end

    desc 'vps: remove one request by its number from list, e.g. rake carto:access_requests:remove[0]'
    task :remove, [:index] => :environment do |_t, args|
      key = RequestAccessController::REDIS_KEY
      raw = $users_metadata.lindex(key, args[:index].to_i) or abort('no such request')
      $users_metadata.lrem(key, 1, raw)
      puts 'removed'
    end
  end
end
