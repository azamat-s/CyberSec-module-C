# Secure Gateway & Network Hardening on Debian 12
## Network Segmentation (VLANs)
- Create Virtual Interfaces
### Create VLAN interfaces
```shell
ip link add link eth0 name eth0.10 type vlan id 10
ip link add link eth0 name eth0.20 type vlan id 20
ip link add link eth0 name eth0.30 type vlan id 30
ip link add link eth0 name eth0.40 type vlan id 40
ip link add link eth0 name eth0.50 type vlan id 50
```
### Assign Gateway IP Addresses
```shell
sudo ip addr add 10.40.0.1/24 dev eth0.10      # Users
sudo ip addr add 10.40.1.1/24 dev eth0.20      # Servers
sudo ip addr add 10.40.2.1/24 dev eth0.30      # Security/SIEM
sudo ip addr add 10.40.3.1/25 dev eth0.40      # Management
sudo ip addr add 10.40.3.129/25 dev eth0.50    # Guest
```
### Bring interfaces up
```shell
for vlan in 10 20 30 40 50; do
    sudo ip link set eth0.$vlan up
done
```
### SSH Hardening
- Secure Remote Access
```shell
sudo nano /etc/ssh/sshd_config
```
### Configuration:
```shell
PermitRootLogin no
PasswordAuthentication yes
PubkeyAuthentication yes
sudo systemctl restart ssh
```
### Verify status
```shell
ss -tulpn | grep sshd
```
### Firewall Configuration (nftables)
- Install and Initialize
```shell
sudo apt update && sudo apt install -y nftables
sudo systemctl enable nftables
```
### Apply Security Ruleset
```shell
sudo nft add table inet filter
sudo nft add chain inet filter input { type filter hook input priority 0 \; policy drop \; }
sudo nft add chain inet filter forward { type filter hook forward priority 0 \; policy drop \; }
sudo nft add chain inet filter output { type filter hook output priority 0 \; policy accept \; }
```
### Allow internal traffic and established connections
```shell
sudo nft add rule inet filter input iif lo accept
sudo nft add rule inet filter input ct state established,related accept
sudo nft add rule inet filter input ip protocol icmp accept
sudo nft add rule inet filter input tcp dport {22, 80} ct state new accept
```
### Inter-VLAN Routing & Isolation
```shell
sudo nft add rule inet filter forward ct state established,related accept
sudo nft add rule inet filter forward ip saddr 10.40.0.0/24 ip daddr 10.40.1.0/24 tcp dport {80, 443} accept
sudo nft add rule inet filter forward ip saddr 10.40.0.0/24 ip daddr 10.40.3.0/25 drop
sudo nft add rule inet filter forward ip saddr 10.40.3.128/25 ip daddr 10.40.0.0/22 drop
```
### Save Ruleset
```shell
nft list ruleset | sudo tee /etc/nftables.conf
```
### Intrusion Prevention (Fail2Ban)
- Protect against Brute-Force
```shell
sudo apt install fail2ban -y
```
### Configuration:
```shell
sudo nano /etc/fail2ban/jail.local
[sshd]
enabled = true
port = ssh
maxretry = 4
findtime = 60
bantime = 600
banaction = nftables-multiport
```
### Restart services
```shell
sudo systemctl restart fail2ban
sudo fail2ban-client status sshd
```
### Web Server Hardening (Nginx)
- Security Headers & Access Control
- Configuration:
```shell
sudo nano /etc/nginx/sites-available/default
server {
    listen 80 default_server;
    autoindex off;
    client_max_body_size 1M;

    add_header X-Frame-Options DENY;
    add_header X-Content-Type-Options nosniff;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location / {
        limit_except GET POST { deny all; }
        if ($http_user_agent ~* (curl|bot|scanner)) { return 403; }
        try_files $uri $uri/ =404;
    }
}
```
### Restart Services
```shell
sudo nginx -t && sudo systemctl restart nginx
```
### IDS Deployment (Suricata)
- Real-time Monitoring
```shell
apt install suricata -y
sudo nano /etc/suricata/rules/suricata.rules
vars:
  address-groups:
    HOME_NET: "[10.40.0.0/24,10.40.1.0/24,10.40.2.0/24,10.40.3.0/25,10.40.3.128/25]"
    EXTERNAL_NET: "!$HOME_NET"

af-packet:
  - interface: ens33

outputs:
  - eve-log:
      enabled: yes

      filetype: regular
      filename: eve.json
```
### Rules:
```shell
sudo nano /etc/suricata/rules/suricata.rules
alert icmp any any -> $HOME_NET any (msg:"ALERT ICMP detected"; sid:1000001; rev:1;)
alert tcp any any -> $HOME_NET 80 (msg:"ALERT Nmap SYN scan"; flags:S; flow:to_server,stateless; threshold:type both, track by_src, count 5, seconds 10; sid:1000002; rev:3;)
alert http any any -> $HOME_NET any (msg:"ALERT suspicious HTTP scanner UA"; http.user_agent; content:"curl"; nocase; sid:1000003; rev:1;)
alert http any any -> $HOME_NET any (msg:"ALERT suspicious HTTP scanner UA bot"; http.user_agent; content:"scanner"; nocase; sid:1000004; rev:1;)
```
### Check and Restart
```shell
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl enable suricata,,,,,
sudo systemctl restart suricata
sudo systemctl status suricata
tail -f /var/log/suricata/eve.json
```
### Final check
```shell
sudo systemctl status ssh
sudo systemctl status nginx
sudo systemctl status fail2ban
sudo systemctl status suricata
sudo nft list ruleset
sudo fail2ban-client status sshd
ss -tulpn | grep -E ':22|:80|:443'
```
