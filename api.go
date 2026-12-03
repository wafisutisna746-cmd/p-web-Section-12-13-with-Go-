package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

type StudentJSON struct {
	ID      int    `json:"id"`
	NIM     string `json:"nim"`
	Name    string `json:"name"`
	MajorID int    `json:"major_id"`
	Major   string `json:"major"`
}

type MajorJSON struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

type MeJSON struct {
	ID        int    `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	CSRFToken string `json:"csrf_token"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return false
	}
	return true
}

func pathID(r *http.Request) (int, bool) {
	id, err := strconv.Atoi(r.PathValue("id"))
	return id, err == nil && id > 0
}

func apiRequireLogin(next protectedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := currentSession(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "Login required.")
			return
		}
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			if !validCSRF(s, r.Header.Get("X-CSRF-Token")) {
				writeError(w, http.StatusForbidden, "Invalid or missing CSRF token.")
				return
			}
		}
		next(w, r, s)
	}
}

func apiRequireAdmin(next protectedHandler) http.HandlerFunc {
	return apiRequireLogin(func(w http.ResponseWriter, r *http.Request, s Session) {
		if !s.IsAdmin() {
			writeError(w, http.StatusForbidden, "Admins only.")
			return
		}
		next(w, r, s)
	})
}

func apiLoginHandler(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if isLoginBlocked(ip) {
		writeError(w, http.StatusTooManyRequests, "Too many failed attempts. Wait 1 minute.")
		return
	}

	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}

	s, ok, err := authenticate(strings.TrimSpace(in.Username), in.Password)
	if err != nil {
		log.Println(err)
		writeError(w, http.StatusInternalServerError, "Server error.")
		return
	}
	if !ok {
		recordFailedLogin(ip)
		writeError(w, http.StatusUnauthorized, "Invalid username or password.")
		return
	}

	clearFailedLogins(ip)
	s = createSession(w, s)
	writeJSON(w, http.StatusOK, MeJSON{
		ID:        s.UserID,
		Username:  s.Username,
		Role:      s.Role,
		CSRFToken: s.CSRFToken,
	})
}

func apiMeHandler(w http.ResponseWriter, r *http.Request, s Session) {
	writeJSON(w, http.StatusOK, MeJSON{
		ID:        s.UserID,
		Username:  s.Username,
		Role:      s.Role,
		CSRFToken: s.CSRFToken,
	})
}

func apiMajorsHandler(w http.ResponseWriter, r *http.Request, s Session) {
	rows, err := db.Query("SELECT id, name FROM majors ORDER BY name")
	if err != nil {
		log.Println(err)
		writeError(w, http.StatusInternalServerError, "Server error.")
		return
	}
	defer rows.Close()

	majors := []MajorJSON{}
	for rows.Next() {
		var m MajorJSON
		if err := rows.Scan(&m.ID, &m.Name); err != nil {
			log.Println(err)
			writeError(w, http.StatusInternalServerError, "Server error.")
			return
		}
		majors = append(majors, m)
	}
	writeJSON(w, http.StatusOK, majors)
}

var nimRegex = regexp.MustCompile(`^[0-9]{5,20}$`)

func validateStudentInput(in *StudentJSON) string {
	in.NIM = strings.TrimSpace(in.NIM)
	in.Name = strings.TrimSpace(in.Name)
	if in.NIM == "" || in.Name == "" || in.MajorID <= 0 {
		return "nim, name, and major_id are required."
	}
	if !nimRegex.MatchString(in.NIM) {
		return "nim must be 5 to 20 digits."
	}
	return ""
}

func fetchOneStudentJSON(id int) (StudentJSON, error) {
	var st StudentJSON
	err := db.QueryRow(`
		SELECT s.id, s.nim, s.name, s.major_id, m.name
		FROM students s
		JOIN majors m ON s.major_id = m.id
		WHERE s.id = ?`, id).
		Scan(&st.ID, &st.NIM, &st.Name, &st.MajorID, &st.Major)
	return st, err
}

func apiListStudentsHandler(w http.ResponseWriter, r *http.Request, s Session) {
	rows, err := db.Query(`
		SELECT s.id, s.nim, s.name, s.major_id, m.name
		FROM students s
		JOIN majors m ON s.major_id = m.id
		ORDER BY s.id DESC`)
	if err != nil {
		log.Println(err)
		writeError(w, http.StatusInternalServerError, "Server error.")
		return
	}
	defer rows.Close()

	list := []StudentJSON{}
	for rows.Next() {
		var st StudentJSON
		if err := rows.Scan(&st.ID, &st.NIM, &st.Name, &st.MajorID, &st.Major); err != nil {
			log.Println(err)
			writeError(w, http.StatusInternalServerError, "Server error.")
			return
		}
		list = append(list, st)
	}
	writeJSON(w, http.StatusOK, list)
}

func apiGetStudentHandler(w http.ResponseWriter, r *http.Request, s Session) {
	id, ok := pathID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid student id.")
		return
	}
	st, err := fetchOneStudentJSON(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "Student not found.")
		return
	}
	if err != nil {
		log.Println(err)
		writeError(w, http.StatusInternalServerError, "Server error.")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func apiCreateStudentHandler(w http.ResponseWriter, r *http.Request, s Session) {
	var in StudentJSON
	if !readJSON(w, r, &in) {
		return
	}
	if msg := validateStudentInput(&in); msg != "" {
		writeError(w, http.StatusUnprocessableEntity, msg)
		return
	}

	res, err := db.Exec("INSERT INTO students (nim, name, major_id) VALUES (?, ?, ?)",
		in.NIM, in.Name, in.MajorID)
	if err != nil {
		switch mysqlErrNo(err) {
		case 1062:
			writeError(w, http.StatusUnprocessableEntity, "NIM already exists.")
		case 1452:
			writeError(w, http.StatusUnprocessableEntity, "Major does not exist.")
		default:
			log.Println(err)
			writeError(w, http.StatusInternalServerError, "Server error.")
		}
		return
	}

	newID, _ := res.LastInsertId()
	st, err := fetchOneStudentJSON(int(newID))
	if err != nil {
		log.Println(err)
		writeError(w, http.StatusInternalServerError, "Server error.")
		return
	}
	writeJSON(w, http.StatusCreated, st)
}

func apiUpdateStudentHandler(w http.ResponseWriter, r *http.Request, s Session) {
	id, ok := pathID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid student id.")
		return
	}

	var in StudentJSON
	if !readJSON(w, r, &in) {
		return
	}
	if msg := validateStudentInput(&in); msg != "" {
		writeError(w, http.StatusUnprocessableEntity, msg)
		return
	}

	res, err := db.Exec("UPDATE students SET nim = ?, name = ?, major_id = ? WHERE id = ?",
		in.NIM, in.Name, in.MajorID, id)
	if err != nil {
		switch mysqlErrNo(err) {
		case 1062:
			writeError(w, http.StatusUnprocessableEntity, "NIM already exists.")
		case 1452:
			writeError(w, http.StatusUnprocessableEntity, "Major does not exist.")
		default:
			log.Println(err)
			writeError(w, http.StatusInternalServerError, "Server error.")
		}
		return
	}

	affected, _ := res.RowsAffected()
	if affected == 0 {
		var exists int
		if err := db.QueryRow("SELECT COUNT(*) FROM students WHERE id = ?", id).Scan(&exists); err == nil && exists == 0 {
			writeError(w, http.StatusNotFound, "Student not found.")
			return
		}
	}

	st, err := fetchOneStudentJSON(id)
	if err != nil {
		log.Println(err)
		writeError(w, http.StatusInternalServerError, "Server error.")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func apiDeleteStudentHandler(w http.ResponseWriter, r *http.Request, s Session) {
	id, ok := pathID(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "Invalid student id.")
		return
	}

	res, err := db.Exec("DELETE FROM students WHERE id = ?", id)
	if err != nil {
		log.Println(err)
		writeError(w, http.StatusInternalServerError, "Server error.")
		return
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		writeError(w, http.StatusNotFound, "Student not found.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func apiDemoPageHandler(w http.ResponseWriter, r *http.Request, s Session) {
	renderTemplate(w, "api.html", struct{ Session Session }{Session: s})
}