// Package daemon держит движок и управляющий API на unix-сокете.
package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"wgsplit/internal/config"
	"wgsplit/internal/engine"
	"wgsplit/internal/i18n"
	"wgsplit/internal/paths"
	"wgsplit/internal/wgconf"
)

type daemon struct {
	p      paths.Paths
	log    *slog.Logger
	mu     sync.Mutex
	eng    *engine.Engine
	stop   context.CancelFunc
	broken chan error
}

func (d *daemon) load(profile string) (*wgconf.Config, error) {
	file, err := d.p.Profile(profile)
	if err != nil {
		return nil, err
	}
	conf, err := wgconf.Load(file)
	if err != nil {
		return nil, i18n.Errorf("профиль %s: %w", profile, err)
	}
	return conf, nil
}

func (d *daemon) launch(profile string) error {
	conf, err := d.load(profile)
	if err != nil {
		return err
	}
	rules, err := config.Load(d.p.Rules())
	if err != nil {
		return err
	}
	eng, err := engine.Start(rules, profile, conf, d.load, d.p.State, d.log)
	if err != nil {
		return err
	}
	d.eng = eng
	go func() {
		<-eng.Done()
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.eng == eng { // не штатная остановка и не смена профиля
			d.fail(i18n.New("интерфейс туннеля исчез"))
		}
	}()
	return nil
}

func (d *daemon) fail(err error) {
	select {
	case d.broken <- err:
	default:
	}
}

func (d *daemon) shutdown() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := d.eng; e != nil {
		d.eng = nil
		e.Stop()
	}
}

// Run работает до отмены ctx, команды stop или сбоя туннеля.
func Run(ctx context.Context, p paths.Paths, log *slog.Logger, ready func()) error {
	if _, err := Call(p, http.MethodGet, "/status", nil); err == nil {
		return i18n.New("wgsplit уже запущен")
	}
	profile, err := p.Active()
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	d := &daemon{p: p, log: log, stop: stop, broken: make(chan error, 1)}

	// Прошлый процесс не отвечает, значит файл сокета остался после сбоя.
	if err := os.Remove(p.Socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", p.Socket)
	if err != nil {
		return i18n.Errorf("управляющий сокет: %w", err)
	}
	defer l.Close()
	if err := os.Chmod(p.Socket, 0o600); err != nil {
		return err
	}
	d.mu.Lock()
	err = d.launch(profile)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: d.routes(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			d.fail(i18n.Errorf("управляющий сокет: %w", err))
		}
	}()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	// Движок останавливается раньше сокета: пока сокет отвечает, stop ждёт.
	defer d.shutdown()
	ready()
	select {
	case <-ctx.Done():
		return nil
	case err := <-d.broken:
		return err
	}
}

func (d *daemon) use(profile string) error {
	if _, err := d.load(profile); err != nil {
		return err
	}
	st, _ := d.eng.Status()
	old := d.eng
	d.eng = nil
	old.Stop()
	if err := d.launch(profile); err != nil {
		if rerr := d.launch(st.Profile); rerr != nil {
			err = i18n.Errorf("%w; вернуть профиль %s тоже не удалось: %w", err, st.Profile, rerr)
			d.fail(err)
			return err
		}
		return i18n.Errorf("%w; возвращён профиль %s", err, st.Profile)
	}
	return d.p.SetActive(profile)
}

func (d *daemon) routes() http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, f func(*http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			d.p.LoadLanguage()
			d.mu.Lock()
			var v any
			err := i18n.New("wgsplit останавливается")
			if d.eng != nil {
				v, err = f(r)
			}
			d.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				v = map[string]string{"error": err.Error()}
			}
			_ = json.NewEncoder(w).Encode(v)
		})
	}
	handle("GET /status", func(*http.Request) (any, error) { return d.eng.Status() })
	handle("POST /stop", func(*http.Request) (any, error) { d.stop(); return nil, nil })
	handle("POST /reload", func(*http.Request) (any, error) {
		r, err := config.Load(d.p.Rules())
		if err != nil {
			return nil, err
		}
		return nil, d.eng.Reload(r)
	})
	handle("POST /use", func(r *http.Request) (any, error) {
		var in struct{ Profile string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			return nil, err
		}
		return nil, d.use(in.Profile)
	})
	return mux
}

// ErrNotRunning означает, что процесс wgsplit не отвечает.
var ErrNotRunning = i18n.New("wgsplit не запущен")

// Call обращается к работающему процессу.
func Call(p paths.Paths, method, path string, in any) ([]byte, error) {
	c := &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", p.Socket)
			if errors.Is(err, os.ErrPermission) {
				return nil, err
			}
			if err != nil {
				return nil, ErrNotRunning
			}
			return conn, nil
		},
	}}
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, "http://wgsplit"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if errors.Is(err, ErrNotRunning) {
		return nil, ErrNotRunning
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		_ = json.Unmarshal(b, &e)
		return nil, errors.New(e.Error)
	}
	return b, nil
}
