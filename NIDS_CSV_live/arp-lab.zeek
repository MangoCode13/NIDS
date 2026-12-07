@load ./detect-arp
hook Notice::policy(n: Notice::Info) {
    if ( n$note == ARPSpoofDetect::Duplicate_MAC_Across_IPs && n?$src &&
         (n$src == 172.30.75.11 || n$src == 172.30.75.12) )
        n$suppress_for = 0secs;
}
