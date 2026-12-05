#!/bin/sh
# A stock RHEL-family host feeds rsyslog from journald (imjournal). A container has no journald,
# so rsyslog reads /dev/log instead (imuxsock). The file rules and the output format are the
# stock ones: authpriv goes to /var/log/secure in the traditional "Dec  4 10:15:00" format.
sed -i -e '/^module(load="imjournal"/,/^\s*StateFile=/d' \
       -e 's/^\(\s*SysSock\.Use="\)off"/\1on"/' /etc/rsyslog.conf
sed -i 's/SysSock.Use="off"/SysSock.Use="on"/' /etc/rsyslog.conf
grep -q 'module(load="imuxsock"' /etc/rsyslog.conf || sed -i '1i module(load="imuxsock")' /etc/rsyslog.conf
/usr/sbin/rsyslogd
