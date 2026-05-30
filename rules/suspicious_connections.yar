rule Known_Malicious_IPs {
    meta:
        description = "Detects connections to known malicious IP addresses"
        severity = "critical"
        category = "network"

    strings:
        $ip1 = "192.168.1.100:"
        $ip2 = "10.0.0.5:"
        $ip3 = "172.16.0.10:"

    condition:
        any of them
}

rule Suspicious_Ports {
    meta:
        description = "Detects connections to commonly used malicious ports"
        severity = "medium"
        category = "network"

    strings:
        $port4444 = ":4444"
        $port1337 = ":1337"
        $port31337 = ":31337"
        $port8080 = ":8080"
        $port9001 = ":9001"
        $port53 = ":53"
        $port22 = ":22"

    condition:
        any of them
}

rule C2_Communication {
    meta:
        description = "Detects potential C2 communication patterns"
        severity = "high"
        category = "c2"

    strings:
        $port1 = ":443"
        $port2 = ":8443"
        $port3 = ":80"
        $domain1 = "evil.com"
        $domain2 = "malware.cn"
        $domain3 = "botnet.io"

    condition:
        ($port1 or $port2 or $port3) and ($domain1 or $domain2 or $domain3)
}
