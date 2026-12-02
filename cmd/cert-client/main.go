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
	if len(os.Args) < 2 || os.Args[1] != "sync" {
		fmt.Fprintln(os.Stderr, "用法: cert-client sync [-config /etc/cert-client/config.json]")
		os.Exit(2)
	}
	flags := flag.NewFlagSet("sync", flag.ExitOnError)
	cfg := flags.String("config", "/etc/cert-client/config.json", "客户端 JSON 配置文件")
	flags.Parse(os.Args[2:])
	if flags.NArg() != 0 {
		flags.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := client.Sync(ctx, *cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("证书同步完成")
}
