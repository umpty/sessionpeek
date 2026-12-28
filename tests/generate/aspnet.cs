using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;

var keys = new DirectoryInfo("/tmp/keys");
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDataProtection().SetApplicationName("fake-app").PersistKeysToFileSystem(keys);
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o => { o.Cookie.Name = ".AspNetCore.Cookies"; });
builder.Services.AddSession();
builder.Services.AddDistributedMemoryCache();
builder.WebHost.UseUrls("http://127.0.0.1:5099");
var app = builder.Build();
app.UseSession();
app.UseAuthentication();
app.MapGet("/login/{n:int}", async (HttpContext http, int n) =>
{
    var claims = new[] { new Claim(ClaimTypes.Name, $"user{n}@example.com"), new Claim(ClaimTypes.Role, n % 2 == 1 ? "admin" : "user") };
    await http.SignInAsync(new ClaimsPrincipal(new ClaimsIdentity(claims, "Cookies")), new AuthenticationProperties { IsPersistent = true, ExpiresUtc = DateTimeOffset.UtcNow.AddHours(1) });
    http.Session.SetString("user", $"user{n}");
    return "ok";
});
await app.StartAsync();

var rows = new List<Dictionary<string, object>>();
using var client = new HttpClient(new HttpClientHandler { UseCookies = false });
for (var n = 0; n < 30; n++)
{
    var response = await client.GetAsync($"http://127.0.0.1:5099/login/{n}");
    foreach (var line in response.Headers.GetValues("Set-Cookie"))
        rows.Add(new() { ["format"] = "aspnet", ["value"] = line, ["email"] = $"user{n}@example.com" });
}
await app.StopAsync();
File.WriteAllLines("/out/aspnet.jsonl", rows.Select(r => JsonSerializer.Serialize(r)));
Console.WriteLine($"written {rows.Count}");
