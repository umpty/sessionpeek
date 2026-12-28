require "json"
require "logger"
require "rails"
require "action_controller/railtie"

out, mode = ARGV
legacy = mode == "legacy"

class CookieApp < Rails::Application
  config.load_defaults 8.0
  config.eager_load = false
  config.logger = Logger.new(nil)
  config.hosts.clear
  config.secret_key_base = "fake-rails-secret-key-base-" + "0123456789abcdef" * 8
  config.session_store :cookie_store, key: "_app_session"
  config.action_dispatch.use_authenticated_cookie_encryption = false if ENV["LEGACY"]
  config.action_dispatch.cookies_digest = "SHA1" if ENV["LEGACY"]
  config.middleware.delete ActionDispatch::HostAuthorization
  routes.append do
    get "/:n", to: "demo#set"
  end
end

class DemoController < ActionController::Base
  def set
    n = params[:n].to_i
    session[:user_id] = 1000 + n
    session[:email] = "user#{n}@example.com"
    session[:role] = n.odd? ? "admin" : "user"
    cookies.signed[:prefs] = { value: { theme: "dark", n: n }, expires: 1.hour.from_now }
    cookies.encrypted[:hidden] = { value: "private-#{n}", httponly: true }
    render plain: "ok"
  end
end

CookieApp.initialize!
rows = []
30.times do |n|
  response = Rack::MockRequest.new(CookieApp).get("/#{n}", "HTTP_HOST" => "localhost")
  raw = response.headers["set-cookie"] || response.headers["Set-Cookie"]
  lines = raw.is_a?(Array) ? raw : raw.to_s.split("\n")
  lines.each do |line|
    name = line.split("=").first
    rows << { format: legacy ? "rails-legacy" : "rails", name: name, value: line,
              secret: CookieApp.config.secret_key_base, user_id: 1000 + n, email: "user#{n}@example.com" }
  end
end
File.write(File.join(out, legacy ? "rails-legacy.jsonl" : "rails.jsonl"), rows.map { |r| JSON.generate(r) }.join("\n") + "\n")
puts "written #{rows.size} #{Rails.version}"
