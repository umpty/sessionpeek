Mix.install([:plug, :phoenix, :jason])

[out] = System.argv()
secret = "fake-phoenix-secret-key-base-" <> String.duplicate("0123456789abcdef", 8)

make_session = fn opts, n ->
  conn =
    Plug.Test.conn(:get, "/")
    |> Map.put(:secret_key_base, secret)
    |> Plug.Session.call(Plug.Session.init(opts))
    |> Plug.Conn.fetch_session()
    |> Plug.Conn.put_session(:user_id, 1000 + n)
    |> Plug.Conn.put_session(:email, "user#{n}@example.com")
    |> Plug.Conn.put_session(:role, if(rem(n, 2) == 1, do: "admin", else: "user"))
    |> Plug.Conn.send_resp(200, "ok")

  cookie = conn.resp_cookies["_app_key"]
  "_app_key=" <> cookie.value <> "; path=/; HttpOnly"
end

signed = [store: :cookie, key: "_app_key", signing_salt: "fake-signing-salt"]
encrypted = signed ++ [encryption_salt: "fake-encryption-salt"]

rows =
  for n <- 0..29, {kind, opts} <- [{"phoenix-signed", signed}, {"phoenix-encrypted", encrypted}] do
    %{format: kind, value: make_session.(opts, n), secret: secret, user_id: 1000 + n, email: "user#{n}@example.com"}
  end

tokens =
  for n <- 0..29 do
    value = Phoenix.Token.sign(secret, "user auth", %{user_id: 1000 + n, email: "user#{n}@example.com"}, max_age: 86400)
    %{format: "phoenix-token", value: value, secret: secret, user_id: 1000 + n}
  end

enc_tokens =
  for n <- 0..9 do
    value = Phoenix.Token.encrypt(secret, "user data", %{user_id: 1000 + n})
    %{format: "phoenix-encrypted-token", value: value, secret: secret}
  end

for {name, list} <- [{"phoenix", rows}, {"phoenix-token", tokens ++ enc_tokens}] do
  File.write!(Path.join(out, name <> ".jsonl"), Enum.map_join(list, "\n", &Jason.encode!/1) <> "\n")
end

IO.puts("written #{length(rows) + length(tokens) + length(enc_tokens)}")
