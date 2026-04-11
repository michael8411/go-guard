package config

type Config struct {
	AbuseCHAuthKey string
	VirusTotalKey  string
	DBPath         string
	TempDir        string
}

func Load() (Config, error) {
	return Config{}, nil
}
