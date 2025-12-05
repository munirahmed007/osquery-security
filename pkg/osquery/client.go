package osquery

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"osquery-security/internal/models"

	"github.com/sirupsen/logrus"
)

// Client represents an osquery client
type Client struct {
	logger     *logrus.Logger
	socketPath string
	osqueryBin string
}

// NewClient creates a new osquery client
func NewClient(logger *logrus.Logger) *Client {
	return &Client{
		logger:     logger,
		socketPath: "/var/osquery/osquery.em",
		osqueryBin: "osqueryi",
	}
}

// SetSocketPath sets the osquery socket path
func (c *Client) SetSocketPath(path string) {
	c.socketPath = path
}

// SetBinaryPath sets the osquery binary path
func (c *Client) SetBinaryPath(path string) {
	c.osqueryBin = path
}

// Query executes an osquery SQL query
func (c *Client) Query(sql string) ([]map[string]interface{}, error) {
	c.logger.Debugf("Executing osquery: %s", sql)

	cmd := exec.Command(c.osqueryBin, "--json", sql)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("osquery execution failed: %v", err)
	}

	var result []map[string]interface{}
	if err := json.Unmarshal(output, &result); err != nil {
		return nil, fmt.Errorf("failed to parse osquery output: %v", err)
	}

	return result, nil
}

// GetNetworkConnections retrieves active network connections
func (c *Client) GetNetworkConnections() ([]models.NetworkConnection, error) {
	sql := `
		SELECT p.pid, p.name, p.cmdline,
			   ps.local_address, ps.local_port,
			   ps.remote_address, ps.remote_port,
			   ps.protocol, ps.state
		FROM process_open_sockets ps
		JOIN processes p ON ps.pid = p.pid
		WHERE ps.state != ''
		ORDER BY ps.local_port;
	`

	results, err := c.Query(sql)
	if err != nil {
		return nil, fmt.Errorf("failed to get network connections: %v", err)
	}

	var connections []models.NetworkConnection
	for _, result := range results {
		conn := models.NetworkConnection{
			PID:        getIntFromResult(result, "pid"),
			LocalAddr:  getStringFromResult(result, "local_address"),
			LocalPort:  getIntFromResult(result, "local_port"),
			RemoteAddr: getStringFromResult(result, "remote_address"),
			RemotePort: getIntFromResult(result, "remote_port"),
			Protocol:   getStringFromResult(result, "protocol"),
			State:      getStringFromResult(result, "state"),
			Process:    getStringFromResult(result, "name"),
			Command:    getStringFromResult(result, "cmdline"),
		}
		connections = append(connections, conn)
	}

	return connections, nil
}

// GetUsers retrieves system users
func (c *Client) GetUsers() ([]models.User, error) {
	sql := `
		SELECT uid, gid, username, description, directory, shell, type
		FROM users
		ORDER BY uid;
	`

	results, err := c.Query(sql)
	if err != nil {
		return nil, fmt.Errorf("failed to get users: %v", err)
	}

	var users []models.User
	for _, result := range results {
		user := models.User{
			UID:         getIntFromResult(result, "uid"),
			GID:         getIntFromResult(result, "gid"),
			Username:    getStringFromResult(result, "username"),
			Description: getStringFromResult(result, "description"),
			Directory:   getStringFromResult(result, "directory"),
			Shell:       getStringFromResult(result, "shell"),
			Type:        getStringFromResult(result, "type"),
		}
		users = append(users, user)
	}

	return users, nil
}

// GetProcesses retrieves running processes
func (c *Client) GetProcesses() ([]models.Process, error) {
	sql := `
		SELECT pid, parent as ppid, name, cmdline, path, cwd, root,
			   uid, gid, start_time, state, nice, on_disk,
			   wired_size, resident_size, total_size
		FROM processes
		ORDER BY pid;
	`

	results, err := c.Query(sql)
	if err != nil {
		return nil, fmt.Errorf("failed to get processes: %v", err)
	}

	var processes []models.Process
	for _, result := range results {
		process := models.Process{
			PID:          getIntFromResult(result, "pid"),
			PPID:         getIntFromResult(result, "ppid"),
			Name:         getStringFromResult(result, "name"),
			Cmdline:      getStringFromResult(result, "cmdline"),
			Path:         getStringFromResult(result, "path"),
			Cwd:          getStringFromResult(result, "cwd"),
			Root:         getStringFromResult(result, "root"),
			UID:          getIntFromResult(result, "uid"),
			GID:          getIntFromResult(result, "gid"),
			StartTime:    getInt64FromResult(result, "start_time"),
			State:        getStringFromResult(result, "state"),
			Nice:         getIntFromResult(result, "nice"),
			OnDisk:       getIntFromResult(result, "on_disk"),
			WiredSize:    getInt64FromResult(result, "wired_size"),
			ResidentSize: getInt64FromResult(result, "resident_size"),
			TotalSize:    getInt64FromResult(result, "total_size"),
		}
		processes = append(processes, process)
	}

	return processes, nil
}

// GetOpenFiles retrieves open file descriptors
func (c *Client) GetOpenFiles() ([]models.OpenFile, error) {
	sql := `
		SELECT pid, fd, path
		FROM process_open_files
		WHERE path != ''
		ORDER BY pid, fd;
	`

	results, err := c.Query(sql)
	if err != nil {
		return nil, fmt.Errorf("failed to get open files: %v", err)
	}

	var openFiles []models.OpenFile
	for _, result := range results {
		file := models.OpenFile{
			PID:  getIntFromResult(result, "pid"),
			FD:   getIntFromResult(result, "fd"),
			Path: getStringFromResult(result, "path"),
		}
		openFiles = append(openFiles, file)
	}

	return openFiles, nil
}

// GetSuspiciousProcesses identifies potentially suspicious processes
func (c *Client) GetSuspiciousProcesses() ([]models.Process, error) {
	sql := `
		SELECT pid, parent as ppid, name, cmdline, path, cwd, root,
			   uid, gid, start_time, state, nice, on_disk,
			   wired_size, resident_size, total_size
		FROM processes
		WHERE on_disk = 0 
		   OR name LIKE '%tmp%' 
		   OR path LIKE '%/tmp/%'
		   OR cmdline LIKE '%nc %'
		   OR cmdline LIKE '%netcat%'
		   OR cmdline LIKE '%/dev/tcp%'
		   OR cmdline LIKE '%wget %'
		   OR cmdline LIKE '%curl %'
		ORDER BY pid;
	`

	results, err := c.Query(sql)
	if err != nil {
		return nil, fmt.Errorf("failed to get suspicious processes: %v", err)
	}

	var processes []models.Process
	for _, result := range results {
		process := models.Process{
			PID:          getIntFromResult(result, "pid"),
			PPID:         getIntFromResult(result, "ppid"),
			Name:         getStringFromResult(result, "name"),
			Cmdline:      getStringFromResult(result, "cmdline"),
			Path:         getStringFromResult(result, "path"),
			Cwd:          getStringFromResult(result, "cwd"),
			Root:         getStringFromResult(result, "root"),
			UID:          getIntFromResult(result, "uid"),
			GID:          getIntFromResult(result, "gid"),
			StartTime:    getInt64FromResult(result, "start_time"),
			State:        getStringFromResult(result, "state"),
			Nice:         getIntFromResult(result, "nice"),
			OnDisk:       getIntFromResult(result, "on_disk"),
			WiredSize:    getInt64FromResult(result, "wired_size"),
			ResidentSize: getInt64FromResult(result, "resident_size"),
			TotalSize:    getInt64FromResult(result, "total_size"),
		}
		processes = append(processes, process)
	}

	return processes, nil
}

// Helper functions to safely extract values from query results
func getStringFromResult(result map[string]interface{}, key string) string {
	if val, ok := result[key]; ok {
		if str, ok := val.(string); ok {
			return str
		}
	}
	return ""
}

func getIntFromResult(result map[string]interface{}, key string) int {
	if val, ok := result[key]; ok {
		switch v := val.(type) {
		case string:
			if strings.TrimSpace(v) == "" {
				return 0
			}
			var i int
			fmt.Sscanf(v, "%d", &i)
			return i
		case float64:
			return int(v)
		case int:
			return v
		}
	}
	return 0
}

func getInt64FromResult(result map[string]interface{}, key string) int64 {
	if val, ok := result[key]; ok {
		switch v := val.(type) {
		case string:
			if strings.TrimSpace(v) == "" {
				return 0
			}
			var i int64
			fmt.Sscanf(v, "%d", &i)
			return i
		case float64:
			return int64(v)
		case int:
			return int64(v)
		case int64:
			return v
		}
	}
	return 0
}
