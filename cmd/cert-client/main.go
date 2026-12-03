package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"certpanel/internal/client"
)

func main() {
	const defaultConfig = "/etc/cert-client/config.yaml"
	if len(os.Args) < 2 || (os.Args[1] != "sync" && os.Args[1] != "heartbeat") {
		fmt.Fprintln(os.Stderr, "Usage: cert-client {sync|heartbeat} [-config /etc/cert-client/config.yaml]")
		os.Exit(2)
	}
	command := os.Args[1]
	flags := flag.NewFlagSet(command, flag.ExitOnError)
	cfg := flags.String("config", "", "path to the client configuration file (default "+defaultConfig+")")
	flags.Parse(os.Args[2:])
	if flags.NArg() != 0 {
		flags.Usage()
		os.Exit(2)
	}
	if *cfg == "" {
		*cfg = defaultConfig
		if _, err := os.Stat(defaultConfig); os.IsNotExist(err) {
			const legacyConfig = "/etc/cert-client/config.json"
			if _, err := os.Stat(legacyConfig); err == nil {
				*cfg = legacyConfig
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run, message := client.Sync, "Certificate synchronization complete"
	if command == "heartbeat" {
		run, message = client.Heartbeat, "Heartbeat sent successfully"
	}
	if err := run(ctx, *cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(message)
}
