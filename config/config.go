package config

import (
	"fmt"

	"github.com/spf13/viper"
)

// Profile is one named scan configuration from the YAML file.
type Profile struct {
	Modules []string `mapstructure:"modules"`
}

// Config is the resolved settings after loading a YAML file.
type Config struct {
	Profiles map[string]Profile `mapstructure:"profiles"`
}

// Load reads a YAML config file and parses it into Config.
// Returns an error if the file doesn't exist or isn't valid YAML —
// caller decides whether that's fatal or just a warning.
func Load(path string) (*Config, error) {
	v := viper.New()
	v.SetConfigFile(path)
	v.SetConfigType("yaml")

	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("reading config file %q: %w", path, err)
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("parsing config file %q: %w", path, err)
	}
	return &cfg, nil
}

// ModulesForProfile returns the module list for a named profile.
// Returns nil if the profile doesn't exist — caller falls back to default.
func (c *Config) ModulesForProfile(name string) []string {
	if c == nil {
		return nil
	}
	p, ok := c.Profiles[name]
	if !ok {
		return nil
	}
	return p.Modules
}