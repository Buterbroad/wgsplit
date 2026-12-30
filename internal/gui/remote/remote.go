// Package remote отделяет окно macOS от прав администратора: окно работает от
// обычного пользователя, а действия выполняет помощник с правами root.
//
// Помощник сам подключается к сокету окна в закрытом каталоге и завершается
// вместе с ним, поэтому постоянно открытого входа с правами root не остаётся.
package remote

import (
	"encoding/json"
	"errors"
	"net"
	"net/rpc"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"wgsplit/internal/gui"
	"wgsplit/internal/i18n"
)

type Request struct{ Method, Args string }

type service struct {
	call func(method, args string) (string, error)
}

// Call вызывается через net/rpc.
func (s *service) Call(r Request, reply *string) (err error) {
	*reply, err = s.call(r.Method, r.Args)
	return err
}

func serve(c net.Conn, call func(method, args string) (string, error)) error {
	srv := rpc.NewServer()
	if err := srv.RegisterName("App", &service{call}); err != nil {
		return err
	}
	srv.ServeConn(c)
	return nil
}

// Serve — помощник: подключается к окну и работает, пока оно открыто.
func Serve(socket string, a *gui.App) error {
	c, err := net.DialTimeout("unix", socket, 10*time.Second)
	if err != nil {
		return err
	}
	return serve(c, func(m, args string) (string, error) { return gui.Dispatch(a, m, args) })
}

// ErrDenied: пользователь отказался вводить пароль администратора.
var ErrDenied = i18n.New("без прав администратора wgsplit не может управлять туннелем")

// App привязывается к окну вместо gui.App.
type App struct {
	pick    func() ([]string, error)
	onTop   func(bool)
	checker bool
	dir     string // закрытый каталог с сокетами
	cmd     func(args ...string) error

	ready  chan struct{} // закрыт, когда подключение установлено или не удалось
	client *rpc.Client
	err    error
	once   sync.Once
	lost   chan struct{} // закрыт, когда главное окно закрылось
	onLost sync.Once
}

// watched сообщает о разрыве соединения.
type watched struct {
	net.Conn
	app *App
}

func (w watched) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	if err != nil {
		w.app.onLost.Do(func() { close(w.app.lost) })
	}
	return n, err
}

// Lost закрывается в окне проверки, когда закрыто главное окно.
func Lost(a *App) <-chan struct{} { return a.lost }

// Window — функции окна, которых нет у этого пакета.
type Window struct {
	Pick  func() ([]string, error)
	OnTop func(bool)
	// Spawn запускает ещё одно окно этой же программы с аргументами.
	Spawn func(args ...string) error
}

// New готовит главное окно, а с непустым socket — окно проверки, которое
// работает через главное.
func New(w Window, socket string) (*App, error) {
	a := &App{pick: w.Pick, onTop: w.OnTop, cmd: w.Spawn, ready: make(chan struct{}), lost: make(chan struct{})}
	if socket != "" {
		a.checker = true
		c, err := net.Dial("unix", socket)
		if err != nil {
			return nil, i18n.New("сначала откройте главное окно wgsplit")
		}
		a.finish(rpc.NewClient(watched{c, a}), nil)
		return a, nil
	}
	var err error
	// Путь к unix-сокету ограничен 104 байтами, $TMPDIR в macOS в него укладывается.
	a.dir, err = os.MkdirTemp("", "wgsplit-")
	return a, err
}

func (a *App) finish(c *rpc.Client, err error) {
	a.once.Do(func() {
		a.client, a.err = c, err
		close(a.ready)
	})
}

// connect запускает помощника через elevate и ждёт его подключения.
func (a *App) connect(elevate func(socket string) error) error {
	socket := filepath.Join(a.dir, "helper")
	l, err := net.Listen("unix", socket)
	if err != nil {
		a.finish(nil, err)
		return err
	}
	defer l.Close()
	if err := elevate(socket); err != nil {
		a.finish(nil, err)
		return err
	}
	_ = l.(*net.UnixListener).SetDeadline(time.Now().Add(20 * time.Second))
	c, err := l.Accept()
	if err != nil {
		err = i18n.New("помощник wgsplit не запустился")
		a.finish(nil, err)
		return err
	}
	a.finish(rpc.NewClient(c), nil)
	return nil
}

// Close убирает сокеты; помощник завершится, когда закроется соединение.
func (a *App) Close() {
	a.finish(nil, i18n.New("окно закрыто"))
	if a.client != nil {
		_ = a.client.Close()
	}
	a.onLost.Do(func() { close(a.lost) })
	if a.dir != "" {
		_ = os.RemoveAll(a.dir)
	}
}

// Connect запрашивает права и обслуживает окна проверки. Вызывается один раз.
func Connect(a *App, elevate func(socket string) error) error {
	if a.checker {
		return nil
	}
	if err := a.connect(elevate); err != nil {
		return err
	}
	l, err := net.Listen("unix", filepath.Join(a.dir, "check"))
	if err != nil {
		return err
	}
	go func() {
		<-a.lost
		_ = l.Close()
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			// Окну проверки доступны только методы, которые ничего не меняют.
			go func() {
				<-a.lost
				_ = c.Close()
			}()
			go func() {
				_ = serve(c, func(m, args string) (string, error) {
					if !slices.Contains(gui.ReadMethods, m) {
						return "", i18n.Errorf("метод %q недоступен окну проверки", m)
					}
					return a.Call(m, args)
				})
			}()
		}
	}()
	return nil
}

// Call передаёт вызов помощнику.
func (a *App) Call(method, args string) (string, error) {
	<-a.ready
	if a.err != nil {
		return "", a.err
	}
	var out string
	err := a.client.Call("App.Call", Request{method, args}, &out)
	if errors.Is(err, rpc.ErrShutdown) || (err != nil && !isServer(err)) {
		return "", i18n.New("связь с помощником потеряна, закройте и снова откройте wgsplit")
	}
	if err == nil && method == "State" && a.checker {
		var s gui.State
		if err := json.Unmarshal([]byte(out), &s); err != nil {
			return "", err
		}
		s.Checker = true
		b, err := json.Marshal(s)
		return string(b), err
	}
	return out, err
}

func isServer(err error) bool {
	var e rpc.ServerError
	return errors.As(err, &e)
}

// Import читает файлы от имени пользователя: доступ к «Загрузкам» и
// «Документам» macOS даёт окну, в котором их выбрали, а не помощнику.
func (a *App) Import() (*gui.Imported, error) {
	paths, err := a.pick()
	if err != nil {
		return nil, err
	}
	files, err := gui.ReadFiles(paths)
	if err != nil {
		return nil, err
	}
	args, err := json.Marshal([]any{files})
	if err != nil {
		return nil, err
	}
	out, err := a.Call("ImportFiles", string(args))
	if err != nil {
		return nil, err
	}
	r := new(gui.Imported)
	return r, json.Unmarshal([]byte(out), r)
}

// languageFile — копия языка для окна: настройки службы читает только root.
func languageFile() (string, error) {
	d, err := os.UserConfigDir()
	return filepath.Join(d, "wgsplit", "language"), err
}

// LoadLanguage включает язык окна до запроса пароля.
func LoadLanguage() {
	if f, err := languageFile(); err == nil {
		if b, err := os.ReadFile(f); err == nil && i18n.Set(string(b)) {
			return
		}
	}
	i18n.Set(i18n.Detect())
}

func (a *App) Language() gui.Languages {
	return gui.Languages{Current: i18n.Current(), List: i18n.Languages()}
}

// UseLanguage переводит само окно вслед за помощником.
func (a *App) UseLanguage(code string) {
	if !i18n.Set(code) {
		return
	}
	if f, err := languageFile(); err == nil && os.MkdirAll(filepath.Dir(f), 0o700) == nil {
		_ = os.WriteFile(f, []byte(code), 0o600)
	}
}

func (a *App) OpenCheckWindow() error {
	return a.cmd("--check", filepath.Join(a.dir, "check"))
}

func (a *App) SetOnTop(on bool) { a.onTop(on) }
