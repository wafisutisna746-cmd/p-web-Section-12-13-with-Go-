package main

import (
	"database/sql"
	"log"

	_ "github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/bcrypt"
)

func main() {
	dsn := "root:@tcp(127.0.0.1:3306)/db_school?charset=utf8mb4"
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte("admin123"), bcrypt.DefaultCost)
	if err != nil {
		log.Fatal(err)
	}

	_, err = db.Exec(`
		INSERT INTO users (username, password, role)
		VALUES ('admin', ?, 'admin')
		ON DUPLICATE KEY UPDATE password = VALUES(password), role = 'admin'`,
		string(hash),
	)
	if err != nil {
		log.Fatal(err)
	}
	log.Println("Admin seeded: admin / admin123")
}