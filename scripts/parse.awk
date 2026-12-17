# Emit tab-separated fields for sshd password failures. A bare line number
# tells the importer that we recognised the event but couldn't parse it.
BEGIN { OFS = "\t" }

{
    sub(/\r$/, "")
    # Syslog has a three-field date. An ISO timestamp takes one field.
    tag = ($1 ~ /^[0-9]+-/) ? 3 : 5
    if ($tag !~ /^sshd(-session)?(\[[0-9]+\])?:$/) next
    if ($(tag+1) != "Failed" || $(tag+2) != "password") next

    timestamp = (tag == 3) ? $1 : $1 " " $2 " " $3
    user = tag + 4
    invalid = ($user == "invalid" && $(user+1) == "user")
    if (invalid) user += 2

    last = NF
    if ($last == "[preauth]") last--
    if ($last == "ssh2") last--
    if ($(tag+3) != "for" || $(user+1) != "from" || $(user+3) != "port" ||
        last != user+4 || $(user+4) !~ /^[0-9]+$/ || /[[:cntrl:]]/) {
        print NR
        next
    }

    print NR, timestamp, $(tag-1), $tag, $user, invalid, $(user+2), $(user+4)
}

END { print "lines", NR }
