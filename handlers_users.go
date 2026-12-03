package main

import (
	"log"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

type UserRow struct {
	ID       int
	Username string
	Role     string
}

type UsersPage struct {
	Session  Session
	Users    []UserRow
	Username string
	Role     string
	Error    string
	Success  string
}

func loadUsers() ([]UserRow, error) {
	rows, err := db.Query("SELECT id, username, role FROM users ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []UserRow
	for rows.Next() {
		var u UserRow
		if err := rows.Scan(&u.ID, &u.Username, &u.Role); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func usersHandler(w http.ResponseWriter, r *http.Request, s Session) {
	page := UsersPage{Session: s, Role: "staff"}

	if r.Method == http.MethodPost {
		username := strings.TrimSpace(r.FormValue("username"))
		password := r.FormValue("password")
		role := r.FormValue("role")
		if role != "admin" && role != "staff" {
			role = "staff"
		}
		page.Username = username
		page.Role = role

		if username == "" || len(password) < 6 {
			page.Error = "Username is required and password must be at least 6 characters."
		} else {
			hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
			if err != nil {
				log.Println(err)
				http.Error(w, "Server error", http.StatusInternalServerError)
				return
			}
			_, err = db.Exec("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
				username, string(hash), role)
			if err != nil {
				if mysqlErrNo(err) == 1062 {
					page.Error = "Username already exists."
				} else {
					log.Println(err)
					http.Error(w, "Server error", http.StatusInternalServerError)
					return
				}
			} else {
				page.Username = ""
				page.Role = "staff"
				page.Success = "User created successfully."
			}
		}
	}

	users, err := loadUsers()
	if err != nil {
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	page.Users = users
	renderTemplate(w, "users.html", page)
}

func deleteUserHandler(w http.ResponseWriter, r *http.Request, s Session) {
	id, err := strconv.Atoi(r.FormValue("id"))
	if err != nil || id <= 0 || id == s.UserID {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	_, err = db.Exec("DELETE FROM users WHERE id = ?", id)
	if err != nil {
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}