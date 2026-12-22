// Command fakecontroller answers the handful of UniFi network application
// reads the poller makes, with synthetic data, so the accessibility sandbox
// (tools/a11y/sandbox.sh -trouble) can show a source in trouble. It listens
// on 127.0.0.1 only and never makes a request of its own.
//
// Its settings carry a decoy list that is not a list, so the poller cannot
// read the honeypot list and the sources screen shows that warning. The
// client, device and network lists are empty.
//
//	go run ./tools/a11y/fakecontroller -port 18492
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"
)

// settings is a rest/setting answer whose device_guard decoy list is a
// string, which Tessera reads as no answer.
const settings = `{"meta":{"rc":"ok"},"data":[
  {"key":"mgmt","led_enabled":true},
  {"key":"device_guard","enabled":true,"decoys":"192.0.2.77"}
]}`

const empty = `{"meta":{"rc":"ok"},"data":[]}`

func main() {
	port := flag.Int("port", 18492, "port to listen on, on 127.0.0.1")
	flag.Parse()

	answer := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "read only", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/s/default/rest/setting", answer(settings))
	mux.HandleFunc("/api/s/default/stat/sta", answer(empty))
	mux.HandleFunc("/api/s/default/stat/device", answer(empty))
	mux.HandleFunc("/api/s/default/rest/networkconf", answer(empty))

	srv := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", *port), Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("fakecontroller: listening on http://%s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}
