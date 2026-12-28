set -e
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
cd / && dotnet new web -o /w --no-restore >/dev/null && cp /gen/aspnet.cs /w/Program.cs && cd /w && dotnet run 2>&1 | tail -5
