package config

import (
	"encoding/json"
	"os"
)

func LoadJsonDB(filename string) (DB, error) {
	file, err := os.ReadFile(filename)
	if err != nil {
		return DB{}, err
	}

	var dbloader DBLoader
	err = json.Unmarshal(file, &dbloader)
	if err != nil {
		return DB{}, err
	}

	return dbloader.DB, nil
}

// func DBLoader(filename string) (DBConfig, error) {
// 	data, err := os.ReadFile(filename)
// 	if err != nil {
// 		return DBConfig{}, err
// 	}

// 	var raw struct {
// 		DB map[string]string `json:"db"`
// 	}
// 	err = json.Unmarshal(data, &raw)
// 	if err != nil {
// 		return DBConfig{}, err
// 	}
// 	if raw.DB == nil {
// 		return DBConfig{}, fmt.Errorf("missing db key in your JSON")
// 	}

// }
