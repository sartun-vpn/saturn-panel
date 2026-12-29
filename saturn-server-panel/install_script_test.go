package main

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestInstallScriptContract(t *testing.T) {
	raw, err := os.ReadFile("scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if !strings.HasPrefix(script, "#!/usr/bin/env bash\n") {
		t.Fatal("install.sh must start with the bash shebang")
	}
	for _, stale := range []string{
		"29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97",
		"b82795893d50ea1ffe92fe5712d14282a024e87ee968cca25afdc4cb0aae6238",
		"saturn-v1.0.0-linux-",
		"github.com/sar" + "tun-vpn",
	} {
		if strings.Contains(script, stale) {
			t.Fatalf("install.sh still contains stale value %q", stale)
		}
	}
	required := []string{
		"[[ $# -le 1 ]]",
		"https://github.com/saturn-vpn/saturn-panel/releases/latest/download",
		"https://github.com/saturn-vpn/saturn/releases/download/$endpoint_tag",
		"SATURN_PANEL_TAG",
		"SATURN_PANEL_BASE_URL",
		"BASE_URL",
		"SATURN_ENDPOINT_TAG",
		"SATURN_ENDPOINT_BASE_URL",
		"saturn-linux-$arch.tar.xz",
		"saturn-linux-$upstream-$endpoint_tag.tar.gz",
		"SHA256SUMS.txt",
		"sha256sum -c --status -",
		`grep -E '^(\./)?saturn$'`,
		`grep -E '(^|/)\.?/?saturn-server$'`,
		`"$work/saturn" version`,
		`"$work/saturn-server" --version`,
		`wait_ready "$port"`,
		"restoring the previous binaries",
		"userdel",
		"groupdel",
		"flock -n 9",
		`ln -sfn "$program/saturn" "$command_path"`,
		`write_unit "$port" "$work/$service.service"`,
		`systemctl daemon-reload`,
		"Public HTTPS URL",
		"ssh -L",
		"sign-in",
	}
	for _, want := range required {
		if !strings.Contains(script, want) {
			t.Fatalf("install.sh is missing expected content %q", want)
		}
	}
	if strings.Contains(script, "[[ $EUID == 0 && $# == 1 ]]") {
		t.Fatal("install.sh must accept a fresh install without arguments")
	}
}

func TestInstallScriptSyntax(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows bash.exe may be a WSL stub; syntax is checked in Linux CI and with Git Bash")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not available on PATH")
	}
	for _, script := range []string{"scripts/install.sh", "scripts/build-release.sh", "scripts/test-native.sh"} {
		output, err := exec.Command(bash, "-n", script).CombinedOutput()
		if err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", script, err, output)
		}
	}
}
