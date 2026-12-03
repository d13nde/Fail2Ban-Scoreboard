# Fail2Ban-Scoreboard
Generate a html-scoreboard from a fail2ban logfile, showing banned hosts and countries of origin.
Only depends on maxminddb to map IP-addresses to countries.

usage: fail2ban_scoreboard [-l LOG]... [-o HTML] [-d DAYS] [-t TOP] [-g MMDB]
defaults:   -l /var/log/fail2ban.log -o fail2ban.html -d 7 -t 20
GeoIP:      -g if GeoLite2-Country/City.mmdb cannot be found on standard locations

Can be used via cron to generate a simple webpage with fail2ban statistics on a daily basis.

Was written in RUST by Claude, prompted by me ;)
