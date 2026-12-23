// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Y.A.C. (yalcer)
// Project: NetBee OS (https://github.com/yalcer/NetBee)

package api

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/yalcer/netbee/netbeed/internal/config"
	"github.com/yalcer/netbee/netbeed/internal/sys"
)

var (
	passwdFilePath = "/etc/passwd"
	groupFilePath  = "/etc/group"
	shadowFilePath = "/etc/shadow"
)

type OSUserInfo struct {
	Username     string   `json:"username"`
	UID          int      `json:"uid"`
	GID          int      `json:"gid"`
	Comment      string   `json:"comment"`
	Home         string   `json:"home"`
	Shell        string   `json:"shell"`
	Role         string   `json:"role"` // "superuser", "admin", "service"
	LoginEnabled bool     `json:"login_enabled"`
	Groups       []string `json:"groups"`
	SSHKeysCount int      `json:"ssh_keys_count"`
}

// parseGroupFileIndex reads /etc/group once into GID and username lookup maps so
// listing all OS users avoids O(U*G) repeated file reads.
func parseGroupFileIndex() (byGID map[int]string, byUser map[string][]string) {
	byGID = map[int]string{}
	byUser = map[string][]string{}
	raw, err := os.ReadFile(groupFilePath)
	if err != nil {
		return byGID, byUser
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		gname := parts[0]
		if gid, err := strconv.Atoi(parts[2]); err == nil {
			if _, exists := byGID[gid]; !exists {
				byGID[gid] = gname
			}
		}
		if parts[3] != "" {
			for _, m := range strings.Split(parts[3], ",") {
				u := strings.TrimSpace(m)
				if u != "" {
					byUser[u] = append(byUser[u], gname)
				}
			}
		}
	}
	return byGID, byUser
}

func resolveGroupsFromIndex(username string, primaryGID int, byGID map[int]string, byUser map[string][]string) []string {
	out := make([]string, 0, 2)
	seen := map[string]bool{}
	if pg, ok := byGID[primaryGID]; ok && pg != "" {
		seen[pg] = true
		out = append(out, pg)
	}
	for _, g := range byUser[username] {
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out
}

func parseAllPasswdUsers() []OSUserInfo {
	raw, err := os.ReadFile(passwdFilePath)
	if err != nil {
		return nil
	}
	byGID, byUser := parseGroupFileIndex()
	var users []OSUserInfo
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			continue
		}
		shell := parts[6]
		loginEnabled := shell != "/bin/false" && shell != "/sbin/nologin" && shell != "/usr/sbin/nologin"
		role := "service"
		if uid == 0 {
			role = "superuser"
		} else if uid >= 1000 && uid < 65534 && loginEnabled {
			role = "admin"
		}
		u := OSUserInfo{
			Username:     parts[0],
			UID:          uid,
			GID:          gid,
			Comment:      parts[4],
			Home:         parts[5],
			Shell:        shell,
			Role:         role,
			LoginEnabled: loginEnabled,
			Groups:       resolveGroupsFromIndex(parts[0], gid, byGID, byUser),
		}
		if u.Home != "" && u.Home != "/" {
			u.SSHKeysCount = len(readAuthorizedKeysFromPath(u.Home + "/.ssh/authorized_keys"))
		}
		users = append(users, u)
	}
	return users
}

func lookupPasswdUser(username string) (OSUserInfo, bool) {
	raw, err := os.ReadFile(passwdFilePath)
	if err != nil {
		return OSUserInfo{}, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 || parts[0] != username {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			return OSUserInfo{}, false
		}
		shell := parts[6]
		loginEnabled := shell != "/bin/false" && shell != "/sbin/nologin" && shell != "/usr/sbin/nologin"
		role := "service"
		if uid == 0 {
			role = "superuser"
		} else if uid >= 1000 && uid < 65534 && loginEnabled {
			role = "admin"
		}
		return OSUserInfo{
			Username:     parts[0],
			UID:          uid,
			GID:          gid,
			Comment:      parts[4],
			Home:         parts[5],
			Shell:        shell,
			Role:         role,
			LoginEnabled: loginEnabled,
			Groups:       []string{},
		}, true
	}
	return OSUserInfo{}, false
}

var managedDaemonUsers = map[string]bool{
	"iperf":  true,
	"chrony": true,
	"dhcpcd": true,
}

func listNetBeeOSUsers() []OSUserInfo {
	all := parseAllPasswdUsers()
	out := make([]OSUserInfo, 0, len(all))
	for _, u := range all {
		if u.UID == 0 || (u.UID >= 1000 && u.UID < 65534) || managedDaemonUsers[u.Username] {
			out = append(out, u)
		}
	}
	return out
}

func setOSUserPassword(username, newPassword string) error {
	if username != "root" && username != "netbee" {
		return errors.New("only interactive accounts ('root' or 'netbee') allow password updates")
	}
	if len(newPassword) < 8 || len(newPassword) > 128 {
		return errors.New("password must be between 8 and 128 characters")
	}
	if strings.ContainsAny(newPassword, "\n\r\x00") {
		return errors.New("password contains forbidden control characters")
	}
	if _, ok := lookupPasswdUser(username); !ok {
		return fmt.Errorf("OS account %q does not exist", username)
	}

	if _, err := sys.RunWithInput(5*time.Second, username+":"+newPassword+"\n", "chpasswd", "-c", "SHA512"); err == nil {
		return nil
	}

	// Fallback if chpasswd is unavailable: hash with BusyBox mkpasswd -m sha-512 via stdin (never pass password in argv)
	res, err := sys.RunWithInput(5*time.Second, newPassword+"\n", "mkpasswd", "-m", "sha-512")
	if err != nil || strings.TrimSpace(res.Stdout) == "" {
		return fmt.Errorf("failed to update OS password via chpasswd or mkpasswd: %w", err)
	}
	hash := strings.TrimSpace(res.Stdout)
	rawShadow, err := os.ReadFile(shadowFilePath)
	if err != nil {
		return err
	}
	days := strconv.FormatInt(time.Now().Unix()/86400, 10)
	lines := strings.Split(string(rawShadow), "\n")
	updated := false
	for i, line := range lines {
		if strings.HasPrefix(line, username+":") {
			fields := strings.Split(line, ":")
			if len(fields) >= 3 {
				fields[1] = hash
				fields[2] = days
				lines[i] = strings.Join(fields, ":")
				updated = true
			}
		}
	}
	if !updated {
		return fmt.Errorf("account %q missing from shadow file", username)
	}
	return config.AtomicWriteFile(shadowFilePath, []byte(strings.Join(lines, "\n")), 0600)
}

func (s *Server) handleGetOSUsers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"users": listNetBeeOSUsers(),
	})
}

func (s *Server) handleSetOSUserPassword(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.PathValue("username"))
	if username != "root" && username != "netbee" {
		writeErr(w, http.StatusBadRequest, "password changes are only permitted for 'root' or 'netbee'")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if err := setOSUserPassword(username, req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if username == "root" && s.Auth != nil {
		_ = s.Auth.SetRootPasswordDefault(false)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"username":              username,
		"root_password_default": s.Auth != nil && s.Auth.RootPasswordDefault(),
	})
}
