package config

import (
	"net/url"
	"strconv"
)

type DB struct {
	Host     string `json:"host"`
	Port     int8   `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Name     string `json:"name"`
	SSLMode  string `json:"sslmode"`
}

func (db DB) DBURL() string {
	u := url.URL{
		Scheme: "postgres",
		Host:   db.Host + ":" + strconv.Itoa(int(db.Port)),
		Path:   db.Name,
		User:   url.UserPassword(db.User, db.Password),
	}
	q := u.Query()
	q.Set("sslmode", db.SSLMode)
	u.RawQuery = q.Encode()

	return u.String()
}

type DBLoader struct {
	DB DB `json:"db"`
}
