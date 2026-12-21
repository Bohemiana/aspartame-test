package systool

import "strings"

// linuxProcessCatalog 是 Linux 目标的内置进程补充库。
//
// 共享的 cross_platform_software_processes.json 主要面向 Windows，Linux 只有
// sshd / docker / systemd 等少量条目，导致 Linux 进程列表里大量常见服务落进
// “未知进程”被过滤掉。这里补一层常用 Linux 服务/运行时/监控进程的识别，
// JSON 里已有的条目优先（loadProcessDB 合并时只补缺失项）。
var linuxProcessCatalog = map[string]processEntry{
	// Web / 运行时
	"nginx":      {NameCN: "Nginx", NameEN: "Nginx", Category: "net", Color: "yellow"},
	"apache2":    {NameCN: "Apache", NameEN: "Apache", Category: "net", Color: "yellow"},
	"httpd":      {NameCN: "Apache HTTPD", NameEN: "Apache HTTPD", Category: "net", Color: "yellow"},
	"php-fpm":    {NameCN: "PHP-FPM", NameEN: "PHP-FPM", Category: "net", Color: "yellow"},
	"php-fpm7.4": {NameCN: "PHP-FPM 7.4", NameEN: "PHP-FPM 7.4", Category: "net", Color: "yellow"},
	"php-fpm8.0": {NameCN: "PHP-FPM 8.0", NameEN: "PHP-FPM 8.0", Category: "net", Color: "yellow"},
	"php-fpm8.1": {NameCN: "PHP-FPM 8.1", NameEN: "PHP-FPM 8.1", Category: "net", Color: "yellow"},
	"php-fpm8.2": {NameCN: "PHP-FPM 8.2", NameEN: "PHP-FPM 8.2", Category: "net", Color: "yellow"},
	"php-fpm8.3": {NameCN: "PHP-FPM 8.3", NameEN: "PHP-FPM 8.3", Category: "net", Color: "yellow"},
	"php-fpm8.4": {NameCN: "PHP-FPM 8.4", NameEN: "PHP-FPM 8.4", Category: "net", Color: "yellow"},
	"caddy":      {NameCN: "Caddy", NameEN: "Caddy", Category: "net", Color: "yellow"},
	"gunicorn":   {NameCN: "Gunicorn", NameEN: "Gunicorn", Category: "net", Color: "yellow"},
	"uwsgi":      {NameCN: "uWSGI", NameEN: "uWSGI", Category: "net", Color: "yellow"},
	"java":       {NameCN: "Java", NameEN: "Java", Category: "dev", Color: "none"},
	"node":       {NameCN: "Node.js", NameEN: "Node.js", Category: "dev", Color: "none"},
	"python":     {NameCN: "Python", NameEN: "Python", Category: "dev", Color: "none"},
	"python3":    {NameCN: "Python 3", NameEN: "Python 3", Category: "dev", Color: "none"},
	"perl":       {NameCN: "Perl", NameEN: "Perl", Category: "dev", Color: "none"},
	"ruby":       {NameCN: "Ruby", NameEN: "Ruby", Category: "dev", Color: "none"},

	// 数据库 / 缓存
	"mysqld":            {NameCN: "MySQL", NameEN: "MySQL", Category: "db", Color: "blue"},
	"mariadbd":          {NameCN: "MariaDB", NameEN: "MariaDB", Category: "db", Color: "blue"},
	"postgres":          {NameCN: "PostgreSQL", NameEN: "PostgreSQL", Category: "db", Color: "blue"},
	"postgresql":        {NameCN: "PostgreSQL", NameEN: "PostgreSQL", Category: "db", Color: "blue"},
	"mongod":            {NameCN: "MongoDB", NameEN: "MongoDB", Category: "db", Color: "blue"},
	"redis-server":      {NameCN: "Redis", NameEN: "Redis", Category: "db", Color: "blue"},
	"memcached":         {NameCN: "Memcached", NameEN: "Memcached", Category: "db", Color: "blue"},
	"clickhouse-server": {NameCN: "ClickHouse", NameEN: "ClickHouse", Category: "db", Color: "blue"},

	// 网络 / 代理 / VPN
	"haproxy":      {NameCN: "HAProxy", NameEN: "HAProxy", Category: "net", Color: "yellow"},
	"keepalived":   {NameCN: "Keepalived", NameEN: "Keepalived", Category: "net", Color: "yellow"},
	"varnishd":     {NameCN: "Varnish", NameEN: "Varnish", Category: "net", Color: "yellow"},
	"dnsmasq":      {NameCN: "DNSMasq", NameEN: "DNSMasq", Category: "net", Color: "blue"},
	"named":        {NameCN: "BIND DNS", NameEN: "BIND DNS", Category: "net", Color: "blue"},
	"chronyd":      {NameCN: "Chrony", NameEN: "Chrony", Category: "net", Color: "none"},
	"ntpd":         {NameCN: "NTP", NameEN: "NTP", Category: "net", Color: "none"},
	"dhclient":     {NameCN: "DHCP Client", NameEN: "DHCP Client", Category: "net", Color: "none"},
	"openvpn":      {NameCN: "OpenVPN", NameEN: "OpenVPN", Category: "net", Color: "blue"},
	"wireguard":    {NameCN: "WireGuard", NameEN: "WireGuard", Category: "net", Color: "blue"},
	"sshd-session": {NameCN: "SSH Session", NameEN: "SSH Session", Category: "net", Color: "yellow"},

	// 系统服务
	"systemd-logind":      {NameCN: "Systemd Login", NameEN: "Systemd Login", Category: "sys", Color: "none"},
	"systemd-udevd":       {NameCN: "Systemd Udev", NameEN: "Systemd Udev", Category: "sys", Color: "none"},
	"systemd-journald":    {NameCN: "Systemd Journal", NameEN: "Systemd Journal", Category: "sys", Color: "none"},
	"systemd-resolved":    {NameCN: "Systemd Resolved", NameEN: "Systemd Resolved", Category: "net", Color: "none"},
	"systemd-timesyncd":   {NameCN: "Systemd Time Sync", NameEN: "Systemd Time Sync", Category: "sys", Color: "none"},
	"networkd-dispatcher": {NameCN: "Network Dispatcher", NameEN: "Network Dispatcher", Category: "sys", Color: "none"},
	"dbus-daemon":         {NameCN: "DBus", NameEN: "DBus", Category: "sys", Color: "none"},
	"cron":                {NameCN: "Cron", NameEN: "Cron", Category: "sys", Color: "none"},
	"crond":               {NameCN: "Cron", NameEN: "Cron", Category: "sys", Color: "none"},
	"rsyslogd":            {NameCN: "Rsyslog", NameEN: "Rsyslog", Category: "sys", Color: "none"},
	"syslogd":             {NameCN: "Syslog", NameEN: "Syslog", Category: "sys", Color: "none"},
	"networkmanager":      {NameCN: "NetworkManager", NameEN: "NetworkManager", Category: "sys", Color: "none"},
	"polkitd":             {NameCN: "PolicyKit", NameEN: "PolicyKit", Category: "sys", Color: "none"},
	"snapd":               {NameCN: "Snapd", NameEN: "Snapd", Category: "sys", Color: "none"},
	"agetty":              {NameCN: "Terminal Login", NameEN: "Terminal Login", Category: "sys", Color: "none"},
	"bash":                {NameCN: "Bash", NameEN: "Bash", Category: "tool", Color: "none"},
	"zsh":                 {NameCN: "Zsh", NameEN: "Zsh", Category: "tool", Color: "none"},

	// 容器 / 编排 / 运维
	"kubelet":     {NameCN: "Kubelet", NameEN: "Kubelet", Category: "devops", Color: "none"},
	"kube-proxy":  {NameCN: "Kube Proxy", NameEN: "Kube Proxy", Category: "devops", Color: "none"},
	"etcd":        {NameCN: "etcd", NameEN: "etcd", Category: "devops", Color: "none"},
	"supervisord": {NameCN: "Supervisor", NameEN: "Supervisor", Category: "devops", Color: "none"},
	"consul":      {NameCN: "Consul", NameEN: "Consul", Category: "devops", Color: "none"},

	// 监控 / 日志采集
	"node_exporter":  {NameCN: "Node Exporter", NameEN: "Node Exporter", Category: "monitor", Color: "none"},
	"telegraf":       {NameCN: "Telegraf", NameEN: "Telegraf", Category: "monitor", Color: "none"},
	"filebeat":       {NameCN: "Filebeat", NameEN: "Filebeat", Category: "monitor", Color: "none"},
	"metricbeat":     {NameCN: "Metricbeat", NameEN: "Metricbeat", Category: "monitor", Color: "none"},
	"prometheus":     {NameCN: "Prometheus", NameEN: "Prometheus", Category: "monitor", Color: "none"},
	"grafana-server": {NameCN: "Grafana", NameEN: "Grafana", Category: "monitor", Color: "none"},
	"ossec-agent":    {NameCN: "OSSEC Agent", NameEN: "OSSEC Agent", Category: "sec", Color: "none"},
	"wazuh-agent":    {NameCN: "Wazuh Agent", NameEN: "Wazuh Agent", Category: "sec", Color: "none"},

	// 常用工具
	"git":    {NameCN: "Git", NameEN: "Git", Category: "dev", Color: "none"},
	"vim":    {NameCN: "Vim", NameEN: "Vim", Category: "tool", Color: "none"},
	"tmux":   {NameCN: "tmux", NameEN: "tmux", Category: "tool", Color: "none"},
	"screen": {NameCN: "GNU Screen", NameEN: "GNU Screen", Category: "tool", Color: "none"},
	"rsync":  {NameCN: "rsync", NameEN: "rsync", Category: "tool", Color: "none"},
	"top":    {NameCN: "top", NameEN: "top", Category: "tool", Color: "none"},
	"htop":   {NameCN: "htop", NameEN: "htop", Category: "tool", Color: "none"},
}

func mergeLinuxProcessCatalog(out map[string]map[string]processEntry) {
	target := out["linux"]
	if target == nil {
		return
	}
	for name, entry := range linuxProcessCatalog {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			continue
		}
		if _, exists := target[key]; !exists {
			target[key] = entry
		}
	}
}
