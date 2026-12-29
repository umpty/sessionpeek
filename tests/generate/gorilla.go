package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/gorilla/securecookie"
)

func main() {
	file, err := os.Create(os.Args[1] + "/gorilla.jsonl")
	if err != nil {
		panic(err)
	}
	defer file.Close()
	for i := 0; i < 20; i++ {
		hashKey := []byte(fmt.Sprintf("fake-gorilla-hash-key-%02d-0123456789", i))
		var coder *securecookie.SecureCookie
		if i%2 == 0 {
			coder = securecookie.New(hashKey, []byte(fmt.Sprintf("fake-gorilla-blk-%02d", i)[:16]))
		} else {
			coder = securecookie.New(hashKey, nil)
		}
		value, err := coder.Encode("session", map[string]string{"user": fmt.Sprintf("user%d", i), "role": "member"})
		if err != nil {
			panic(err)
		}
		row, _ := json.Marshal(map[string]any{"format": "gorilla", "value": value, "encrypted": i%2 == 0})
		fmt.Fprintln(file, string(row))
	}
	fmt.Println("written 20")
}
