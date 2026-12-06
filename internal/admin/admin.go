package admin

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"certpanel/internal/requestip"
	"certpanel/internal/store"
)

//go:embed templates.html panel.css panel.js theme-init.js certpost-icon.png certpost-icon.svg
var assets embed.FS

//go:embed VERSION
var versionFile string

var publicAssetTypes = map[string]string{
	"/panel.css":         "text/css; charset=utf-8",
	"/theme-init.js":     "text/javascript; charset=utf-8",
	"/panel.js":          "text/javascript; charset=utf-8",
	"/certpost-icon.png": "image/png",
	"/certpost-icon.svg": "image/svg+xml",
}

const (
	sessionCookie = "__Host-cert-session"
	loginCookie   = "__Host-cert-login"
	panelFragment = "X-CertPost-Fragment"
)

type server struct {
	store        *store.Store
	key          [32]byte
	views        *template.Template
	trusted      requestip.Proxies
	ipLookup     http.Client
	domainLookup domainLookups
	mu           sync.Mutex
	sessions     map[string]session
	attempts     map[string]attempt
	nextSweep    time.Time
}

type keyReceipt struct {
	token   string
	client  string
	expires time.Time
}

type session struct {
	receipts map[string]keyReceipt
	csrf     string
	expires  time.Time
}

type attempt struct {
	n     int
	until time.Time
}

func New(s *store.Store, adminKey string) (http.Handler, error) {
	if utf8.RuneCountInString(adminKey) < 64 {
		return nil, errors.New("管理员密钥至少需要 64 个字符")
	}
	views, err := template.New("panel").Funcs(template.FuncMap{
		"date": formatDate, "tr": translate, "result": translateResult,
		"providerName": dnsProviderName,
		"auditAction":  func(action string) string { return auditActions[action] },
		"auditDate":    func(at int64) string { return time.Unix(at, 0).In(panelTimeZone).Format("2006-01-02 15:04:05") },
		"dictDomain":   func(page view, certificate domain) downloadView { return downloadView{page, certificate} },
		"dictIP": func(page view, action string, id int64, ip string) ipLookupView {
			return ipLookupView{Page: page, Action: action, ID: id, IP: ip}
		},
	}).ParseFS(assets, "templates.html")
	if err != nil {
		return nil, err
	}
	trusted, err := requestip.Configured()
	if err != nil {
		return nil, err
	}
	return &server{store: s, key: sha256.Sum256([]byte(adminKey)), views: views, trusted: trusted,
		ipLookup: http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		sessions: make(map[string]session), attempts: make(map[string]attempt)}, nil
}

var panelTimeZone = time.FixedZone("UTC+8", 8*60*60)

func formatDate(t int64) string {
	if t == 0 {
		return "—"
	}
	return time.Unix(t, 0).In(panelTimeZone).Format("2006-01-02 15:04")
}

func cookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	path := r.URL.Path
	if contentType, ok := publicAssetTypes[path]; ok {
		if r.Method != http.MethodGet {
			http.Error(w, translate(requestLang(r), "不支持此请求方式"), 405)
			return
		}
		data, _ := assets.ReadFile(path[1:])
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(data)
		return
	}
	if !panelPath(path) {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		if lang := r.URL.Query().Get("lang"); supportedLang(lang) {
			cookie(w, languageCookie, lang, 365*24*60*60)
		}
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, translate(requestLang(r), "表单无效或过大"), 400)
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, translate(requestLang(r), "跨站请求被拒绝"), 403)
			return
		}
	} else if r.Method != http.MethodGet {
		http.Error(w, translate(requestLang(r), "不支持此请求方式"), 405)
		return
	}
	if path == "/login" {
		s.login(w, r)
		return
	}
	c, err := r.Cookie(sessionCookie)
	var current session
	if err == nil {
		s.mu.Lock()
		current = s.sessions[c.Value]
		s.mu.Unlock()
	}
	if !current.expires.After(time.Now()) {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, "/login", 303)
		} else {
			http.Error(w, translate(requestLang(r), "请重新登录"), 401)
		}
		return
	}
	if path == "/credentials/domains" || path == "/domains/expiration" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, translate(requestLang(r), "不支持此请求方式"), http.StatusMethodNotAllowed)
			return
		}
		s.lookupDomainData(w, r)
		return
	}
	ipLookup := path == "/audit/ip-lookup" || path == "/clients/ip-lookup"
	if ipLookup && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, translate(requestLang(r), "不支持此请求方式"), http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(current.csrf)) != 1 {
			http.Error(w, translate(requestLang(r), "表单校验失败，请刷新后重试"), 403)
			return
		}
		if ipLookup {
			s.lookupIP(w, r)
			return
		}
		if path == "/logout" {
			event := s.adminEvent(r, "logout")
			event.Result = "success"
			s.note(r, event)
			s.mu.Lock()
			delete(s.sessions, c.Value)
			s.mu.Unlock()
			cookie(w, sessionCookie, "", -1)
			http.Redirect(w, r, "/login", 303)
			return
		}
		s.mutate(w, r, current.csrf)
		return
	}
	if path == "/" {
		http.Redirect(w, r, "/domains", 303)
		return
	}
	s.page(w, r, current.csrf)
}

func panelPath(path string) bool {
	switch path {
	case "/", "/login", "/logout", "/domains", "/domains/expiration", "/credentials", "/credentials/domains", "/clients", "/clients/ip-lookup", "/audit", "/audit/ip-lookup":
		return true
	}
	section, action, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	return panelAction(section, action)
}

func (s *server) ip(r *http.Request) string {
	return s.trusted.IP(r)
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		csrf, err := store.NewToken()
		if err != nil {
			http.Error(w, translate(requestLang(r), "无法创建登录表单"), 500)
			return
		}
		cookie(w, loginCookie, csrf, 600)
		s.render(w, r, 200, "login", view{CSRF: csrf, Title: "管理员登录"})
		return
	}
	c, err := r.Cookie(loginCookie)
	if err != nil || len(c.Value) != 64 || subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.PostForm.Get("csrf"))) != 1 {
		http.Error(w, translate(requestLang(r), "登录表单已失效，请刷新后重试"), 403)
		return
	}
	now := time.Now()
	ip := s.ip(r)
	s.mu.Lock()
	if !now.Before(s.nextSweep) {
		for k, v := range s.attempts {
			if !v.until.After(now) {
				delete(s.attempts, k)
			}
		}
		for k, v := range s.sessions {
			if !v.expires.After(now) {
				delete(s.sessions, k)
			}
		}
		s.nextSweep = now.Add(time.Minute)
	}
	lim := s.attempts[ip]
	if !lim.until.After(now) {
		lim = attempt{until: now.Add(10 * time.Minute)}
	}
	if lim.n >= 8 || (lim.n == 0 && len(s.attempts) >= 10000) {
		s.mu.Unlock()
		w.Header().Set("Retry-After", "600")
		s.render(w, r, 429, "login", view{CSRF: c.Value, Title: "管理员登录", Error: "登录尝试过多，请在十分钟后重试。"})
		return
	}
	input := sha256.Sum256([]byte(r.PostForm.Get("key")))
	if subtle.ConstantTimeCompare(input[:], s.key[:]) != 1 {
		lim.n++
		s.attempts[ip] = lim
		s.mu.Unlock()
		s.render(w, r, 401, "login", view{CSRF: c.Value, Title: "管理员登录", Error: "管理密钥不正确。"})
		return
	}
	delete(s.attempts, ip)
	// Only a valid administrator can create a session.
	id, err := store.NewToken()
	if err != nil {
		s.mu.Unlock()
		http.Error(w, translate(requestLang(r), "无法创建会话"), 500)
		return
	}
	csrf, err := store.NewToken()
	if err != nil {
		s.mu.Unlock()
		http.Error(w, translate(requestLang(r), "无法创建会话"), 500)
		return
	}
	s.sessions[id] = session{csrf: csrf, expires: now.Add(8 * time.Hour)}
	s.mu.Unlock()
	event := s.adminEvent(r, "login")
	event.Result = "success"
	s.note(r, event)
	cookie(w, loginCookie, "", -1)
	cookie(w, sessionCookie, id, 8*60*60)
	http.Redirect(w, r, "/domains", 303)
}

func (s *server) render(w http.ResponseWriter, r *http.Request, status int, name string, v view) {
	v.Lang = requestLang(r)
	v.ProgramVersion = strings.TrimSpace(versionFile)
	path := r.URL.Path
	query := r.URL.Query()
	if name == "error" {
		path = "/" + v.Section
		query = url.Values{}
	}
	query.Del("receipt")
	query.Set("lang", "zh-CN")
	v.ChineseURL = (&url.URL{Path: path, RawQuery: query.Encode()}).String()
	query.Set("lang", "en")
	v.EnglishURL = (&url.URL{Path: path, RawQuery: query.Encode()}).String()
	if name == "panel" || name == "error" {
		w.Header().Add("Vary", panelFragment)
		if r.Header.Get(panelFragment) == "1" {
			if name == "panel" {
				name = "panelContent"
			} else {
				name = "errorMessage"
			}
		}
	}
	var b bytes.Buffer
	if err := s.views.ExecuteTemplate(&b, name, v); err != nil {
		http.Error(w, translate(requestLang(r), "管理页面渲染失败"), 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}
