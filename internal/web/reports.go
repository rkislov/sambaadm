package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
	"github.com/xuri/excelize/v2"
	"golang.org/x/image/font/gofont/goregular"
	"sambaadm/internal/auth"
	"sambaadm/internal/opsdb"
	"sambaadm/internal/service"
)

type domainReport struct {
	Title, Domain string
	From, Until   time.Time
	Columns       []string
	Rows          [][]string
}

func reportPeriod(days int) bool { return days == 1 || days == 7 || days == 30 }
func (s *Server) makeReport(ctx context.Context, db *opsdb.Store, kind string, days int, filter string) (domainReport, error) {
	// Records use millisecond precision and the store excludes the upper bound.
	now := time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	out := domainReport{Domain: dnsFromBaseDN(s.cfg.LDAP.BaseDN), From: now.AddDate(0, 0, -days), Until: now, Rows: [][]string{}}
	if !reportPeriod(days) || len(filter) > 128 {
		return out, errOperation
	}
	add := func(values ...string) {
		if strings.Contains(strings.ToLower(strings.Join(values, " ")), strings.ToLower(filter)) {
			out.Rows = append(out.Rows, values)
		}
	}
	switch kind {
	case "sla":
		out.Title = "Доступность контроллеров"
		out.Columns = []string{"Контроллер", "Замеров", "DNS", "LDAP", "Kerberos", "Helper", "Последний, UTC"}
		type totals struct {
			N, DNS, LDAP, Krb, Helper int
			Last                      time.Time
		}
		all := map[string]*totals{}
		err := db.Walk(ctx, "sample", out.From, now, func(at time.Time, data []byte) error {
			var v historicalSample
			if json.Unmarshal(data, &v) != nil || v.Node == "" {
				return errOperation
			}
			if all[v.Node] == nil {
				all[v.Node] = &totals{}
			}
			n := all[v.Node]
			n.N++
			n.DNS += intFlag(v.DNS)
			n.LDAP += intFlag(v.LDAP)
			n.Krb += intFlag(v.Kerberos)
			n.Helper += intFlag(v.Helper)
			if at.After(n.Last) {
				n.Last = at
			}
			return nil
		})
		if err != nil {
			return out, err
		}
		for name, n := range all {
			percent := func(x int) string { return fmt.Sprintf("%.2f%%", 100*float64(x)/float64(n.N)) }
			add(name, strconv.Itoa(n.N), percent(n.DNS), percent(n.LDAP), percent(n.Krb), percent(n.Helper), n.Last.Format("02.01 15:04"))
		}
		slices.SortFunc(out.Rows, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	case "security":
		out.Title = "Безопасность домена"
		out.Columns = []string{"Проверка", "Результат", "Объекты и рекомендации"}
		scores, e := db.List(ctx, "score", out.From, now, 10001)
		if e != nil {
			return out, e
		}
		if len(scores) > 10000 {
			return out, errOperation
		}
		if len(scores) > 0 {
			var latest, first service.Assessment
			if json.Unmarshal(scores[0].Data, &latest) != nil || json.Unmarshal(scores[len(scores)-1].Data, &first) != nil {
				return out, errOperation
			}
			add("Оценка", fmt.Sprintf("%d/100", latest.Score), fmt.Sprintf("%s UTC · первый замер %d/100 · вес проверок %d из %d", latest.At.UTC().Format("02.01 15:04"), first.Score, latest.Checked, latest.Possible))
			for _, f := range latest.Findings {
				status := strconv.Itoa(len(f.Objects))
				if f.Unknown {
					status += " (неполно)"
				}
				add(f.Name, status, f.Advice)
				for _, obj := range f.Objects {
					add(f.Name, "Проверить", obj)
				}
			}
		}
		counts := map[string]int{}
		if e := db.Walk(ctx, "event", out.From, now, func(_ time.Time, data []byte) error {
			var ev monitorEvent
			if e := json.Unmarshal(data, &ev); e != nil {
				return e
			}
			if !ev.Cleared {
				counts[ev.Kind]++
			}
			return nil
		}); e != nil {
			return out, e
		}
		for name, n := range counts {
			add("События", strconv.Itoa(n), name)
		}
	case "recovery":
		out.Title = "Проверки восстановления и копирование"
		out.Columns = []string{"Дата UTC", "Задание", "Состояние", "Длительность", "Результат"}
		if err := db.Walk(ctx, "job", out.From, now, func(at time.Time, raw []byte) error {
			var j jobResult
			if json.Unmarshal(raw, &j) != nil {
				return errOperation
			}
			if slices.Contains([]string{"backup", "verify", "objects", "restore"}, j.Task) {
				elapsed := "—"
				if !j.Started.IsZero() && j.Finished.After(j.Started) {
					elapsed = j.Finished.Sub(j.Started).Round(time.Second).String()
				}
				add(at.Format("02.01 15:04"), j.Task, j.Status, elapsed, j.Result)
			}
			return nil
		}); err != nil {
			return out, err
		}
	default:
		return out, errOperation
	}
	if len(out.Rows) > 10000 {
		return out, fmt.Errorf("Более 10 000 строк. Сократите период или уточните фильтр")
	}
	return out, nil
}

// Select the same columns in the preview and in the downloaded file.
func (r *domainReport) selectColumns(raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > 64 {
		return errOperation
	}
	var ids []int
	for _, part := range strings.Split(raw, ",") {
		id, err := strconv.Atoi(part)
		if err != nil || id < 0 || id >= len(r.Columns) || slices.Contains(ids, id) {
			return errOperation
		}
		ids = append(ids, id)
	}
	project := func(row []string) []string {
		out := make([]string, len(ids))
		for i, id := range ids {
			out[i] = row[id]
		}
		return out
	}
	r.Columns = project(r.Columns)
	for i, row := range r.Rows {
		r.Rows[i] = project(row)
	}
	return nil
}

func (r domainReport) caption() string {
	return fmt.Sprintf("%s · %s — %s UTC", r.Domain, r.From.Format("02.01.2006 15:04"), r.Until.Format("02.01.2006 15:04"))
}
func (r domainReport) file(format string) ([]byte, error) {
	switch format {
	case "xlsx":
		book := excelize.NewFile()
		defer book.Close()
		sheet := book.GetSheetName(0)
		rows := append([][]string{{r.Title}, {r.caption()}, r.Columns}, r.Rows...)
		for i, row := range rows {
			for j, x := range row {
				cell, _ := excelize.CoordinatesToCellName(j+1, i+1)
				if e := book.SetCellStr(sheet, cell, x); e != nil {
					return nil, e
				}
			}
		}
		last, _ := excelize.ColumnNumberToName(len(r.Columns))
		if e := book.SetColWidth(sheet, "A", last, 26); e != nil {
			return nil, e
		}
		if len(r.Rows) > 0 {
			if e := book.AutoFilter(sheet, "A3:"+last+strconv.Itoa(len(rows)), nil); e != nil {
				return nil, e
			}
		}
		buf, e := book.WriteToBuffer()
		if e != nil {
			return nil, e
		}
		return buf.Bytes(), nil
	case "pdf":
		pdf := fpdf.New("L", "mm", "A4", "")
		pdf.AddUTF8FontFromBytes("Go", "", goregular.TTF)
		pdf.SetMargins(13, 14, 13)
		pdf.SetHeaderFunc(func() {
			pdf.SetTextColor(10, 95, 84)
			pdf.SetFont("Go", "", 15)
			pdf.CellFormat(0, 9, r.Title, "", 1, "", false, 0, "")
			pdf.SetFont("Go", "", 10)
			pdf.CellFormat(0, 7, r.caption(), "", 1, "", false, 0, "")
			pdf.SetTextColor(25, 46, 62)
			pdf.SetFillColor(230, 242, 241)
			pdf.CellFormat(0, 8, strings.Join(r.Columns, "   /   "), "", 1, "", true, 0, "")
			pdf.Ln(2)
		})
		pdf.AddPage()
		if len(r.Rows) == 0 {
			pdf.MultiCell(0, 7, "Нет данных за выбранный период", "", "L", false)
		}
		for _, row := range r.Rows {
			pdf.MultiCell(0, 6, strings.Join(row, "   /   "), "B", "L", false)
		}
		var b bytes.Buffer
		if e := pdf.Output(&b); e != nil {
			return nil, e
		}
		return b.Bytes(), nil
	}
	return nil, errOperation
}
func (s *Server) reportDownload(w http.ResponseWriter, r *http.Request) {
	if !requireRole(w, r, auth.CanAdmin) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	days, _ := strconv.Atoi(q.Get("days"))
	format := q.Get("format")
	db, e := s.db(r.Context())
	if e != nil {
		http.Error(w, "База недоступна", 503)
		return
	}
	report, e := s.makeReport(r.Context(), db, q.Get("kind"), days, q.Get("q"))
	if e != nil {
		http.Error(w, "Проверьте параметры и доступность истории", 400)
		return
	}
	if report.selectColumns(q.Get("columns")) != nil {
		http.Error(w, "Проверьте выбранные столбцы", 400)
		return
	}
	raw, e := report.file(format)
	if e != nil {
		http.Error(w, "Не удалось сформировать отчёт", 400)
		return
	}
	w.Header().Set("Content-Type", reportMIME[format])
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="sambaadm-%s-%d.%s"`, q.Get("kind"), days, format))
	w.Write(raw)
}

var reportMIME = map[string]string{"pdf": "application/pdf", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}

func reportMessage(base []byte, files map[string][]byte) []byte {
	var out bytes.Buffer
	m := multipart.NewWriter(&out)
	head, text, _ := bytes.Cut(base, []byte("Content-Type: text/plain"))
	out.Write(head)
	fmt.Fprintf(&out, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n", m.Boundary())
	_, body, _ := bytes.Cut(text, []byte("\r\n\r\n"))
	p, _ := m.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=UTF-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
	p.Write(body)
	for _, ext := range []string{"pdf", "xlsx"} {
		p, _ = m.CreatePart(textproto.MIMEHeader{"Content-Type": {reportMIME[ext]}, "Content-Disposition": {fmt.Sprintf(`attachment; filename="sambaadm.%s"`, ext)}, "Content-Transfer-Encoding": {"base64"}})
		data := base64.StdEncoding.EncodeToString(files[ext])
		for len(data) > 0 {
			n := min(len(data), 76)
			fmt.Fprint(p, data[:n], "\r\n")
			data = data[n:]
		}
	}
	m.Close()
	return out.Bytes()
}
func (s *Server) mailReport(ctx context.Context, db *opsdb.Store, j schedule) (string, error) {
	raw, e := s.monitorDomain(ctx, opsInput{}, false)
	if e != nil {
		return "", e
	}
	cfg := raw.(domainSnapshot).Settings
	smtp, ok := s.monitorSMTP()
	if !ok || !cfg.Enabled || !slices.Contains(cfg.Channels, "email") || !mailAddress(cfg.Email) {
		return "Проверьте SMTP и канал email", errOperation
	}
	report, e := s.makeReport(ctx, db, j.Report, j.Days, "")
	if e != nil {
		return "", e
	}
	files := map[string][]byte{}
	for ext := range reportMIME {
		data, e := report.file(ext)
		if e != nil || len(data) > 6<<20 {
			return "Ошибка создания вложения или превышен лимит 6 МиБ", errOperation
		}
		files[ext] = data
	}
	item := haMailDelivery{To: cfg.Email, Event: haNotification{Type: "domain-alert", Node: report.Title + " · " + report.caption(), At: time.Now().UTC()}}
	if sendMailParts(ctx, smtp, item, notificationDigest(item), "", files).state != "sent" {
		return "Отправка отчёта не подтверждена", errOperation
	}
	return "PDF и XLSX переданы SMTP", nil
}
