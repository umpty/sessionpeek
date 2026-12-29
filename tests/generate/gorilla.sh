set -e
mkdir -p /g && cd /g
cp /gen/gorilla.go main.go
go mod init gen > /dev/null 2>&1
go get github.com/gorilla/securecookie 2>&1 | tail -2
go run . /out
