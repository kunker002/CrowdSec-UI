package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kunker002/CrowdSec-UI/internal/auth"
	"github.com/kunker002/CrowdSec-UI/internal/config"
	"github.com/kunker002/CrowdSec-UI/internal/crowdsec"
	"github.com/kunker002/CrowdSec-UI/internal/server"
)

// Version is injected at build time via -ldflags "-X main.Version=vX.Y.Z".
var Version = "dev"

//go:embed web/*
var embeddedWeb embed.FS

func main() {
	showVersion := flag.Bool("version", false, "打印版本号并退出")
	cfgMgr := config.Load()
	if *showVersion {
		fmt.Printf("crowdsec-ui %s\n", Version)
		return
	}
	cfg := cfgMgr.Get()

	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("加载内嵌前端资源失败: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	guard := auth.NewGuard(cfgMgr)
	engine := crowdsec.NewEngine(cfgMgr)
	engine.Start(ctx)

	srv := server.New(cfgMgr, engine, guard, webSub)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		st := engine.Status()
		log.Printf("CrowdSec-UI (%s) 已启动 -> http://localhost%s (数据源模式: %s | LAPI: %s)",
			Version, normalizeListenLog(cfg.ListenAddr), st.Mode, cfg.LAPIURL)
		if cfg.AuthEnabled {
			if cfg.GeneratedInitPW != "" {
				log.Printf("[安全认证] 已启用登录与防爆破保护 (连续失败 %d 次锁定 %d 分钟)", cfg.AuthMaxRetry, cfg.AuthBanMinutes)
				log.Printf("[初始凭据] 管理员账号: %s | 随机初始密码: %s (请登录后在右上角「安全」中修改，或启动时使用 -auth-pass 指定)",
					cfg.AuthUsername, cfg.GeneratedInitPW)
			} else {
				log.Printf("[安全认证] 已启用登录与防爆破保护 | 管理员账号: %s | 连续失败 %d 次锁定 %d 分钟",
					cfg.AuthUsername, cfg.AuthMaxRetry, cfg.AuthBanMinutes)
			}
		} else {
			log.Printf("[安全警告] 当前已通过 -auth=false 关闭控制台登录认证，请确保仅监听在内网或受信任回环地址")
		}
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTP 服务启动失败: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("正在优雅关闭 CrowdSec-UI 服务...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutCtx)
}

func normalizeListenLog(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return addr
	}
	return ":" + addr
}
