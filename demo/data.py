"""What the fictional servers run. Real public software, with real old and recent versions.

Every server is invented: names of example.com, and addresses of 192.0.2.0/24, which exist nowhere.
"""

# Packages of the distributions. {component: {release: [(package, version, source)]}}, the oldest
# version first. `source`: empty when it has the name and the version of the package.
DEBIAN_11, DEBIAN_12, DEBIAN_13 = "debian:bullseye", "debian:bookworm", "debian:trixie"
UBUNTU_20, UBUNTU_24 = "ubuntu:focal", "ubuntu:noble"
ROCKY_8, ROCKY_9 = "rocky:8", "rocky:9"

SYSTEMS = {
    DEBIAN_11: ("debian", "Debian GNU/Linux 11 (bullseye)", "11.11"),
    DEBIAN_12: ("debian", "Debian GNU/Linux 12 (bookworm)", "12.15"),
    DEBIAN_13: ("debian", "Debian GNU/Linux 13 (trixie)", "13.8"),
    UBUNTU_20: ("ubuntu", "Ubuntu 20.04.6 LTS", "20.04"),
    UBUNTU_24: ("ubuntu", "Ubuntu 24.04.5 LTS", "24.04"),
    ROCKY_8: ("rocky_linux", "Rocky Linux 8.10 (Green Obsidian)", "8.10"),
    ROCKY_9: ("rocky_linux", "Rocky Linux 9.9 (Blue Onyx)", "9.9"),
}

# (version, source package). Without a source, it is linked to no package: always on Ubuntu, and
# elsewhere when the server was not started again since its last update.
KERNELS = {
    DEBIAN_11: [("5.10.223-1", "")],
    DEBIAN_12: [("6.1.128-1", ""), ("6.1.164-1", "")],
    DEBIAN_13: [("6.12.63-1", "")],
    UBUNTU_20: [("5.4.0-216", "")],
    UBUNTU_24: [("6.8.0-90", "")],
    ROCKY_8: [("4.18.0-553.201.1.el8_10", "kernel")],
    ROCKY_9: [("5.14.0-741.22.1.el9_9", "kernel"), ("5.14.0-741.38.1.el9_9", "kernel")],
}

PACKAGES = {
    "openssh_server": {
        DEBIAN_11: [("openssh-server", "1:8.4p1-5+deb11u3", "openssh")],
        DEBIAN_12: [
            ("openssh-server", "1:9.2p1-2+deb12u1", "openssh"),
            ("openssh-server", "1:9.2p1-2+deb12u6", "openssh"),
            ("openssh-server", "1:9.2p1-2+deb12u10", "openssh"),
        ],
        DEBIAN_13: [
            ("openssh-server", "1:10.0p1-7+deb13u1", "openssh"),
            ("openssh-server", "1:10.0p1-7+deb13u4", "openssh"),
        ],
        UBUNTU_20: [("openssh-server", "1:8.2p1-4ubuntu0.13", "openssh")],
        UBUNTU_24: [("openssh-server", "1:9.6p1-3ubuntu13.20", "openssh")],
        ROCKY_8: [("openssh-server", "8.0p1-35.el8_10", "openssh")],
        ROCKY_9: [("openssh-server", "9.9p1-17.el9_9.rocky.0.1", "openssh")],
    },
    "openssl": {
        DEBIAN_11: [("openssl", "1.1.1w-0+deb11u1", "")],
        DEBIAN_12: [
            ("openssl", "3.0.11-1~deb12u2", ""),
            ("openssl", "3.0.20-1~deb12u2", ""),
            ("openssl", "3.0.22-1~deb12u2", ""),
        ],
        DEBIAN_13: [
            ("openssl", "3.5.4-1~deb13u2", ""),
            ("openssl", "3.5.10-1~deb13u1", ""),
        ],
        UBUNTU_20: [("openssl", "1.1.1f-1ubuntu2.24", "")],
        UBUNTU_24: [("openssl", "3.0.13-0ubuntu3.18", "")],
        ROCKY_8: [("openssl", "1:1.1.1k-19.el8_10", "")],
        ROCKY_9: [("openssl", "1:3.5.10-1.el9_9", "")],
    },
    "python3": {
        DEBIAN_12: [("python3.11", "3.11.2-6+deb12u4", ""), ("python3.11", "3.11.2-6+deb12u9", "")],
        DEBIAN_13: [("python3.13", "3.13.5-2+deb13u1", ""), ("python3.13", "3.13.5-2+deb13u5", "")],
        UBUNTU_20: [("python3.8", "3.8.10-0ubuntu1~20.04.18", "")],
        UBUNTU_24: [("python3.12", "3.12.3-1ubuntu0.19", "")],
        ROCKY_9: [("python3-libs", "3.9.25-17.el9_9.1", "python3.9")],
    },
    "perl": {
        DEBIAN_12: [("perl-base", "5.36.0-7+deb12u4", "perl")],
        DEBIAN_13: [("perl-base", "5.40.1-6+deb13u1", "perl")],
        ROCKY_9: [("perl-interpreter", "4:5.32.1-484.el9_8", "perl")],
    },
    "nginx": {
        DEBIAN_12: [("nginx", "1.22.1-9+deb12u1", ""), ("nginx", "1.22.1-9+deb12u12", "")],
        DEBIAN_13: [("nginx", "1.26.3-3+deb13u1", ""), ("nginx", "1.26.3-3+deb13u12", "")],
        UBUNTU_20: [("nginx", "1.18.0-0ubuntu1.7", "")],
        UBUNTU_24: [("nginx", "1.24.0-2ubuntu7.23", "")],
        ROCKY_9: [("nginx", "2:1.20.1-32.el9_9.2.rocky.0.1", "")],
    },
    "apache": {
        DEBIAN_12: [("apache2", "2.4.59-1~deb12u1", ""), ("apache2", "2.4.72-1~deb12u1", "")],
        DEBIAN_13: [("apache2", "2.4.72-1~deb13u1", "")],
        ROCKY_9: [("httpd", "2.4.62-18.el9_9.1", "")],
    },
    "php": {
        DEBIAN_12: [
            ("php8.2-common", "8.2.18-1~deb12u1", "php8.2"),
            ("php8.2-common", "8.2.37-1~deb12u1", "php8.2"),
        ],
        DEBIAN_13: [("php8.4-common", "8.4.29-1~deb13u1", "php8.4")],
        UBUNTU_20: [("php7.4-common", "7.4.3-4ubuntu2.29", "php7.4")],
    },
    "postgresql_server": {
        DEBIAN_12: [
            ("postgresql-15", "15.7-0+deb12u1", ""),
            ("postgresql-15", "15.20-0+deb12u1", ""),
        ],
        DEBIAN_13: [
            ("postgresql-17", "17.6-0+deb13u1", ""),
            ("postgresql-17", "17.12-0+deb13u1", ""),
        ],
        UBUNTU_20: [("postgresql-12", "12.22-0ubuntu0.20.04.4", "")],
        ROCKY_9: [("postgresql-server", "13.23-11.el9_9", "postgresql")],
    },
    "mariadb_server": {
        DEBIAN_12: [
            ("mariadb-server", "1:10.11.6-0+deb12u1", "mariadb"),
            ("mariadb-server", "1:10.11.19-0+deb12u1", "mariadb"),
        ],
        DEBIAN_13: [("mariadb-server", "1:11.8.6-0+deb13u1", "mariadb")],
    },
    "redis": {
        DEBIAN_12: [
            ("redis-tools", "5:7.0.15-1~deb12u1", "redis"),
            ("redis-tools", "5:7.0.15-1~deb12u10", "redis"),
        ],
        DEBIAN_13: [("redis-tools", "5:8.0.2-3+deb13u3", "redis")],
    },
    "haproxy": {
        DEBIAN_12: [("haproxy", "2.6.12-1+deb12u1", ""), ("haproxy", "2.6.12-1+deb12u4", "")],
        DEBIAN_13: [("haproxy", "3.0.11-1+deb13u6", "")],
        ROCKY_9: [("haproxy", "2.8.14-4.el9_9.1", "")],
    },
    "samba": {
        DEBIAN_12: [
            ("samba", "2:4.17.12+dfsg-0+deb12u1", ""),
            ("samba", "2:4.17.12+dfsg-0+deb12u5", ""),
        ],
        ROCKY_8: [("samba", "4.19.4-18.el8_10", "")],
    },
    "postfix": {
        DEBIAN_12: [("postfix", "3.7.11-0+deb12u1", "")],
        DEBIAN_13: [("postfix", "3.10.13-0+deb13u1", "")],
    },
    "dovecot": {
        DEBIAN_12: [("dovecot-core", "1:2.3.19.1+dfsg1-2.1+deb12u2", "dovecot")],
        DEBIAN_13: [("dovecot-core", "1:2.4.1+dfsg1-6+deb13u7", "dovecot")],
    },
    "bind9": {
        DEBIAN_12: [("bind9", "1:9.18.28-1~deb12u1", ""), ("bind9", "1:9.18.49-1~deb12u3", "")],
        DEBIAN_13: [("bind9", "1:9.20.30-1~deb13u1", "")],
    },
    "squid": {
        DEBIAN_12: [("squid", "5.7-2+deb12u1", "")],
        DEBIAN_13: [("squid", "6.13-2+deb13u4", "")],
    },
    "openvpn": {
        DEBIAN_12: [("openvpn", "2.6.3-1+deb12u2", ""), ("openvpn", "2.6.14-0+deb12u3", "")],
        DEBIAN_13: [("openvpn", "2.6.14-1+deb13u4", "")],
    },
    "keepalived": {
        DEBIAN_12: [("keepalived", "1:2.2.7-1+b2", "keepalived 1:2.2.7-1")],
        DEBIAN_13: [("keepalived", "1:2.3.3-1", "")],
        ROCKY_9: [("keepalived", "2.2.8-6.el9", "")],
    },
    "dnsmasq": {
        DEBIAN_12: [("dnsmasq-base", "2.90-4~deb12u1", "dnsmasq")],
        DEBIAN_13: [("dnsmasq-base", "2.91-1+deb13u2", "dnsmasq")],
    },
    "snmpd": {
        DEBIAN_12: [("snmpd", "5.9.3+dfsg-2+deb12u1", "net-snmp")],
        DEBIAN_13: [("snmpd", "5.9.4+dfsg-2+deb13u1", "net-snmp")],
        ROCKY_9: [("net-snmp", "1:5.9.1-22.el9_9.1", "")],
    },
    "memcached": {
        DEBIAN_12: [("memcached", "1.6.18-1+deb12u1", "")],
        DEBIAN_13: [("memcached", "1.6.38-1", "")],
    },
    "tomcat": {
        DEBIAN_12: [("tomcat10", "10.1.6-1+deb12u1", ""), ("tomcat10", "10.1.60-1~deb12u1", "")],
        DEBIAN_13: [("tomcat11", "11.0.22-1~deb13u1", "")],
        ROCKY_9: [("tomcat", "1:9.0.123-1.el9_9", "")],
    },
}

# What does not come from the distribution. {component: (origin, name, [versions])}
OTHERS = {
    "docker": ("command", "docker --version", ["24.0.7", "25.0.18", "28.5.2", "29.10.2"]),
    "golang": ("command", "/usr/local/go/bin/go version", ["1.21.6", "1.26.12"]),
    "nodejs": ("package", "nodejs", ["18.20.4", "20.20.2", "22.24.0", "24.24.0"]),
    "mongodb_server": ("package", "mongodb-org-server", ["6.0.14", "7.0.50", "8.0.40"]),
    "mysql_server": ("package", "mysql-community-server", ["8.0.36", "8.4.13"]),
    "grafana": ("package", "grafana", ["11.6.0", "12.3.11", "13.0.16", "13.4.1"]),
    "elasticsearch": ("package", "elasticsearch", ["7.17.18", "8.19.27", "9.5.9"]),
    "kibana": ("package", "kibana", ["7.17.18", "8.19.27"]),
    "zabbix": ("package", "zabbix-agent2", ["6.0.20", "7.0.33", "7.4.17"]),
    "gitlab": ("package", "gitlab-ce", ["18.9.2", "19.6.4"]),
    "terraform": ("package", "terraform", ["1.5.7", "1.17.3"]),
    "vault": ("package", "vault", ["1.15.6", "2.2.3"]),
    "prometheus": ("package", "prometheus", ["2.45.0", "3.17.0"]),
    "telegraf": ("package", "telegraf", ["1.30.0", "1.41.0"]),
    "jenkins": ("http", "http://localhost:8080", ["2.441", "2.568.3"]),
    "sonarqube": ("http", "http://localhost:9000/api/server/version", ["26.12.0.136340"]),
    "traefik": ("docker", "traefik", ["2.10.7", "3.6.25", "3.8.3"]),
    "keycloak": ("docker", "quay.io/keycloak/keycloak", ["24.0.5", "26.8.4"]),
    "kafka": ("docker", "apache/kafka", ["3.7.0", "4.3.2"]),
    "nextcloud": ("docker", "nextcloud", ["28.0.14", "33.0.12"]),
    "wordpress": ("docker", "wordpress", ["6.4.1", "7.1.5"]),
    "rabbitmq": ("docker", "rabbitmq", ["3.12.10", "4.3.9"]),
    "portainer": ("docker", "portainer/portainer-ce", ["2.19.4", "latest"]),
    "n8n": ("docker", "n8nio/n8n", ["1.20.0"]),
}

# {role: (first letters of the server, number of servers, components beside those of every server)}
EVERY = ["openssh_server", "openssl", "python3", "perl"]
ROLES = [
    ("web", 10, ["nginx", "php", "certain:zabbix", "wordpress", "nextcloud"]),
    ("app", 8, ["nodejs", "certain:docker", "traefik", "keycloak", "tomcat"]),
    ("db", 8, ["certain:postgresql_server", "mariadb_server", "mysql_server", "mongodb_server"]),
    ("cache", 4, ["certain:redis", "memcached", "rabbitmq"]),
    ("proxy", 4, ["certain:haproxy", "certain:keepalived", "squid", "apache"]),
    ("ci", 4, ["certain:docker", "jenkins", "gitlab", "sonarqube", "golang", "terraform"]),
    ("mon", 4, ["certain:prometheus", "grafana", "snmpd", "telegraf", "elasticsearch", "kibana"]),
    ("net", 4, ["bind9", "dnsmasq", "openvpn", "snmpd", "certain:samba"]),
    ("mail", 2, ["certain:postfix", "certain:dovecot"]),
    (
        "tool",
        2,
        ["certain:docker", "certain:vault", "certain:n8n", "certain:portainer", "certain:kafka"],
    ),
]
SITES = ["paris", "lyon", "madrid"]

# Installed in the last days, so that the CVEs found each day are not all old.
# {(component, version): hours}
RECENT = {
    ("jenkins", "2.441"): 9,
    ("grafana", "11.6.0"): 4 * 24,
    ("gitlab", "18.9.2"): 11 * 24,
    ("n8n", "1.20.0"): 16 * 24,
    ("zabbix", "6.0.20"): 23 * 24,
    ("mongodb_server", "6.0.14"): 27 * 24,
}
# An admin already said which products of the NVD they are. The others wait for a decision.
CONFIRMED = ["linux_kernel", "docker", "gitlab", "jenkins", "sonarqube", "wordpress", "nextcloud"]
CONFIRMED += ["keycloak", "vault"]
