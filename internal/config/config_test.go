package config

import "testing"

func TestDefauts(t *testing.T) {
	t.Setenv("COGNITO_LOCAL_DB", ":memory:")
	c, err := DepuisEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != 9229 || c.Host != "127.0.0.1" || !c.UI || c.DevCodes || c.DevReset || c.FastHash {
		t.Fatalf("défauts = %+v", c)
	}
	if c.Endpoint != "http://127.0.0.1:9229" {
		t.Fatalf("endpoint = %s", c.Endpoint)
	}
}

func TestSurchargesEtInvalides(t *testing.T) {
	t.Setenv("COGNITO_LOCAL_DB", ":memory:")
	t.Setenv("COGNITO_LOCAL_PORT", "9999")
	t.Setenv("COGNITO_LOCAL_UI", "off")
	t.Setenv("COGNITO_LOCAL_DEV_CODES", "on")
	t.Setenv("COGNITO_LOCAL_FAST_HASH", "on")
	c, err := DepuisEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != 9999 || c.UI || !c.DevCodes || !c.FastHash {
		t.Fatalf("surcharges = %+v", c)
	}
	t.Setenv("COGNITO_LOCAL_PORT", "abc")
	if _, err := DepuisEnv(); err == nil {
		t.Fatal("port invalide accepté")
	}
	t.Setenv("COGNITO_LOCAL_PORT", "9229")
	t.Setenv("COGNITO_LOCAL_UI", "peut-etre")
	if _, err := DepuisEnv(); err == nil {
		t.Fatal("booléen invalide accepté")
	}
}
