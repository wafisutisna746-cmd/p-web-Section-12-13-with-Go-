package main

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
)

type StudentRow struct {
	ID        int
	NIM       string
	Name      string
	MajorName string
}

type Major struct {
	ID   int
	Name string
}

type StudentForm struct {
	ID      int
	NIM     string
	Name    string
	MajorID int
}

type IndexPage struct {
	Session  Session
	Students []StudentRow
}

type FormPage struct {
	Session Session
	Student StudentForm
	Majors  []Major
	Error   string
}

func loadMajors() ([]Major, error) {
	rows, err := db.Query("SELECT id, name FROM majors ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var majors []Major
	for rows.Next() {
		var m Major
		if err := rows.Scan(&m.ID, &m.Name); err != nil {
			return nil, err
		}
		majors = append(majors, m)
	}
	return majors, rows.Err()
}

func indexHandler(w http.ResponseWriter, r *http.Request, s Session) {
	rows, err := db.Query(`
		SELECT s.id, s.nim, s.name, m.name AS major_name
		FROM students s
		JOIN majors m ON s.major_id = m.id
		ORDER BY s.id DESC`)
	if err != nil {
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	page := IndexPage{Session: s}
	for rows.Next() {
		var st StudentRow
		if err := rows.Scan(&st.ID, &st.NIM, &st.Name, &st.MajorName); err != nil {
			log.Println(err)
			http.Error(w, "Server error", http.StatusInternalServerError)
			return
		}
		page.Students = append(page.Students, st)
	}
	renderTemplate(w, "index.html", page)
}

func createHandler(w http.ResponseWriter, r *http.Request, s Session) {
	majors, err := loadMajors()
	if err != nil {
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}

	if r.Method == http.MethodGet {
		renderTemplate(w, "create.html", FormPage{Session: s, Majors: majors})
		return
	}

	majorID, _ := strconv.Atoi(r.FormValue("major_id"))
	form := StudentForm{
		NIM:     strings.TrimSpace(r.FormValue("nim")),
		Name:    strings.TrimSpace(r.FormValue("name")),
		MajorID: majorID,
	}

	if form.NIM == "" || form.Name == "" || form.MajorID == 0 {
		renderTemplate(w, "create.html", FormPage{Session: s, Student: form, Majors: majors, Error: "All fields are required."})
		return
	}

	_, err = db.Exec("INSERT INTO students (nim, name, major_id) VALUES (?, ?, ?)", form.NIM, form.Name, form.MajorID)
	if err != nil {
		if mysqlErrNo(err) == 1062 {
			renderTemplate(w, "create.html", FormPage{Session: s, Student: form, Majors: majors, Error: "NIM already exists."})
			return
		}
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func editHandler(w http.ResponseWriter, r *http.Request, s Session) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}

	majors, err := loadMajors()
	if err != nil {
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}

	if r.Method == http.MethodGet {
		var st StudentForm
		err := db.QueryRow("SELECT id, nim, name, major_id FROM students WHERE id = ?", id).
			Scan(&st.ID, &st.NIM, &st.Name, &st.MajorID)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			log.Println(err)
			http.Error(w, "Server error", http.StatusInternalServerError)
			return
		}
		renderTemplate(w, "edit.html", FormPage{Session: s, Student: st, Majors: majors})
		return
	}

	majorID, _ := strconv.Atoi(r.FormValue("major_id"))
	form := StudentForm{
		ID:      id,
		NIM:     strings.TrimSpace(r.FormValue("nim")),
		Name:    strings.TrimSpace(r.FormValue("name")),
		MajorID: majorID,
	}

	if form.NIM == "" || form.Name == "" || form.MajorID == 0 {
		renderTemplate(w, "edit.html", FormPage{Session: s, Student: form, Majors: majors, Error: "All fields are required."})
		return
	}

	_, err = db.Exec("UPDATE students SET nim = ?, name = ?, major_id = ? WHERE id = ?",
		form.NIM, form.Name, form.MajorID, id)
	if err != nil {
		if mysqlErrNo(err) == 1062 {
			renderTemplate(w, "edit.html", FormPage{Session: s, Student: form, Majors: majors, Error: "NIM already exists."})
			return
		}
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func deleteHandler(w http.ResponseWriter, r *http.Request, s Session) {
	id, err := strconv.Atoi(r.FormValue("id"))
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	_, err = db.Exec("DELETE FROM students WHERE id = ?", id)
	if err != nil {
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}