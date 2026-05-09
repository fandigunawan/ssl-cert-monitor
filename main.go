package main

import (
	"crypto/tls"
	"database/sql"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

//go:embed static/*
var staticFiles embed.FS

type Domain struct {
	ID          int64     `json:"id"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	CommonName  string    `json:"common_name"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	DaysLeft    int       `json:"days_left"`
	Status      string    `json:"status"`
	LastChecked time.Time `json:"last_checked"`
	ResolvedIPs string    `json:"resolved_ips"`
	Error       string    `json:"error"`
}

type AddDomainRequest struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type DeleteRequest struct {
	ID int64 `json:"id"`
}

var db *sql.DB

func initDB() {
	var err error
	db, err = sql.Open("sqlite3", "./ssl_monitor.db")
	if err != nil {
		log.Fatal(err)
	}

	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS domains (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		host TEXT NOT NULL,
		port INTEGER NOT NULL DEFAULT 443,
		common_name TEXT,
		issuer TEXT,
		not_before DATETIME,
		not_after DATETIME,
		days_left INTEGER,
		status TEXT,
		last_checked DATETIME,
		error TEXT,
		resolved_ips TEXT,
		UNIQUE(host, port)
	)`)
	if err != nil {
		log.Fatal(err)
	}
	// migrate existing DBs
	db.Exec(`ALTER TABLE domains ADD COLUMN resolved_ips TEXT`)
}

func checkSSL(host string, port int) Domain {
	d := Domain{Host: host, Port: port, LastChecked: time.Now()}

	if addrs, err := net.LookupHost(host); err == nil {
		d.ResolvedIPs = strings.Join(addrs, ", ")
	}
	addr := fmt.Sprintf("%s:%d", host, port)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
	})
	if err != nil {
		d.Status = "error"
		d.Error = err.Error()
		return d
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		d.Status = "error"
		d.Error = "no certificates found"
		return d
	}

	cert := certs[0]
	d.CommonName = cert.Subject.CommonName
	d.NotBefore = cert.NotBefore
	d.NotAfter = cert.NotAfter

	issuers := []string{}
	for _, org := range cert.Issuer.Organization {
		issuers = append(issuers, org)
	}
	if len(issuers) == 0 {
		d.Issuer = cert.Issuer.CommonName
	} else {
		d.Issuer = strings.Join(issuers, ", ")
	}

	now := time.Now()
	daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)
	d.DaysLeft = daysLeft
	d.Error = ""

	if now.After(cert.NotAfter) {
		d.Status = "expired"
	} else if daysLeft <= 1 {
		d.Status = "critical"
	} else if daysLeft <= 3 {
		d.Status = "warning"
	} else if daysLeft <= 7 {
		d.Status = "soon"
	} else {
		d.Status = "ok"
	}

	return d
}

func upsertDomain(d Domain) error {
	_, err := db.Exec(`INSERT INTO domains (host, port, common_name, issuer, not_before, not_after, days_left, status, last_checked, error, resolved_ips)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(host, port) DO UPDATE SET
			common_name=excluded.common_name,
			issuer=excluded.issuer,
			not_before=excluded.not_before,
			not_after=excluded.not_after,
			days_left=excluded.days_left,
			status=excluded.status,
			last_checked=excluded.last_checked,
			error=excluded.error,
			resolved_ips=excluded.resolved_ips`,
		d.Host, d.Port, d.CommonName, d.Issuer,
		d.NotBefore, d.NotAfter, d.DaysLeft, d.Status,
		d.LastChecked, d.Error, d.ResolvedIPs)
	return err
}

func getDomains() ([]Domain, error) {
	rows, err := db.Query(`SELECT id, host, port, COALESCE(common_name,''), COALESCE(issuer,''),
		COALESCE(not_before, ''), COALESCE(not_after, ''), COALESCE(days_left,0),
		COALESCE(status,''), COALESCE(last_checked,''), COALESCE(error,''), COALESCE(resolved_ips,'')
		FROM domains ORDER BY days_left ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var domains []Domain
	for rows.Next() {
		var d Domain
		var notBefore, notAfter, lastChecked string
		err := rows.Scan(&d.ID, &d.Host, &d.Port, &d.CommonName, &d.Issuer,
			&notBefore, &notAfter, &d.DaysLeft, &d.Status, &lastChecked, &d.Error, &d.ResolvedIPs)
		if err != nil {
			continue
		}
		if notBefore != "" {
			d.NotBefore, _ = time.Parse("2006-01-02T15:04:05Z07:00", notBefore)
			if d.NotBefore.IsZero() {
				d.NotBefore, _ = time.Parse("2006-01-02 15:04:05.999999999-07:00", notBefore)
			}
		}
		if notAfter != "" {
			d.NotAfter, _ = time.Parse("2006-01-02T15:04:05Z07:00", notAfter)
			if d.NotAfter.IsZero() {
				d.NotAfter, _ = time.Parse("2006-01-02 15:04:05.999999999-07:00", notAfter)
			}
		}
		if lastChecked != "" {
			d.LastChecked, _ = time.Parse("2006-01-02T15:04:05Z07:00", lastChecked)
			if d.LastChecked.IsZero() {
				d.LastChecked, _ = time.Parse("2006-01-02 15:04:05.999999999-07:00", lastChecked)
			}
		}
		domains = append(domains, d)
	}
	return domains, nil
}

func refreshAll() {
	log.Println("Refreshing SSL checks...")
	rows, err := db.Query(`SELECT host, port FROM domains`)
	if err != nil {
		return
	}
	defer rows.Close()

	type entry struct {
		host string
		port int
	}
	var entries []entry
	for rows.Next() {
		var e entry
		rows.Scan(&e.host, &e.port)
		entries = append(entries, e)
	}
	rows.Close()

	for _, e := range entries {
		d := checkSSL(e.host, e.port)
		upsertDomain(d)
	}
}

func handleDomains(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		domains, err := getDomains()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if domains == nil {
			domains = []Domain{}
		}
		json.NewEncoder(w).Encode(domains)

	case http.MethodPost:
		var req AddDomainRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		req.Host = strings.TrimSpace(strings.ToLower(req.Host))
		req.Host = strings.TrimPrefix(req.Host, "https://")
		req.Host = strings.TrimPrefix(req.Host, "http://")
		req.Host = strings.Split(req.Host, "/")[0]
		if req.Port == 0 {
			req.Port = 443
		}
		d := checkSSL(req.Host, req.Port)
		if err := upsertDomain(d); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		json.NewEncoder(w).Encode(d)

	case http.MethodDelete:
		var req DeleteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		db.Exec(`DELETE FROM domains WHERE id = ?`, req.ID)
		w.WriteHeader(http.StatusOK)
	}
}

func handleRefresh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	refreshAll()
	domains, err := getDomains()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if domains == nil {
		domains = []Domain{}
	}
	json.NewEncoder(w).Encode(domains)
}

func handleRefreshOne(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	var host string
	var port int
	err := db.QueryRow(`SELECT host, port FROM domains WHERE id = ?`, req.ID).Scan(&host, &port)
	if err != nil {
		http.Error(w, "not found", 404)
		return
	}
	d := checkSSL(host, port)
	upsertDomain(d)
	json.NewEncoder(w).Encode(d)
}

func backgroundRefresh() {
	for {
		time.Sleep(1 * time.Minute)
		refreshAll()
	}
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// Pass control to the next handler
		next.ServeHTTP(w, r)

		// Log details after the request is processed
		log.Printf(
			"%s %s %s %s %s",
			r.Method,
			r.RequestURI,
			r.RemoteAddr,
			time.Since(start),
			r.UserAgent(),
		)
	})
}

func main() {
	port := flag.String("port", "8080", "port to run the server on")
	
	// 2. Parse the flags
	flag.Parse()
	
	initDB()
	go backgroundRefresh()

	staticFS := http.FS(staticFiles)
	mux := http.NewServeMux()
	mux.Handle("/static/", http.FileServer(staticFS))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, err := staticFiles.ReadFile("static/index.html")
		if err != nil {
			http.Error(w, "not found", 404)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write(data)
	})
	mux.HandleFunc("/api/domains", handleDomains)
	mux.HandleFunc("/api/refresh", handleRefresh)
	mux.HandleFunc("/api/refresh-one", handleRefreshOne)

	addr := ":" + *port
	fmt.Println("SSL Monitor running at http://localhost" + addr)
	log.Fatal(http.ListenAndServe(addr, loggingMiddleware(mux)))
}
