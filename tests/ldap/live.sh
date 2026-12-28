#!/usr/bin/env bash
# Test the LDAP client against real OpenLDAP and Samba servers with synthetic
# users. Use a disposable machine only: this needs root, writes below /etc/ldap
# and /var/lib/ldap, and starts a domain controller on 127.0.0.1.
# Ubuntu packages: slapd ldap-utils samba samba-ad-dc samba-ad-provision
# Set SAMBA_PYTHON when /usr/bin/python3 is not the distribution's version.
set -euo pipefail
test "${AUTHIKA_DISPOSABLE:-}" = 1 || {
    echo 'Set AUTHIKA_DISPOSABLE=1 on a disposable machine to run this' >&2
    exit 1
}
cd "$(dirname "$0")/../.."
root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }

python=${SAMBA_PYTHON:-/usr/bin/python3}
work=$(mktemp -d)
chmod 755 "$work"
name=authika-$(basename "$work" | tr -cd 'A-Za-z0-9')
# The packaged AppArmor profile limits slapd to its own directories.
config=/etc/ldap/$name
data=/var/lib/ldap/$name
finish() {
    status=$?
    for server in slapd samba; do
        "$work/$server" stop >/dev/null 2>&1 || true
    done
    if [ "$status" != 0 ]; then
        tail -n 40 "$work"/*.log >&2 || true
    fi
    root rm -rf "$work" "$config" "$data"
    exit "$status"
}
trap finish EXIT

# One root, and one certificate per server.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=root -keyout "$work/root.key" -out "$work/root.pem" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=foreign -keyout "$work/foreign.key" -out "$work/foreign.pem" 2>/dev/null
certificate() {
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
        -keyout "$work/$1.key" -out "$work/$1.csr" 2>/dev/null
    openssl x509 -req -in "$work/$1.csr" -CA "$work/root.pem" -CAkey "$work/root.key" \
        -CAcreateserial -days 1 -extfile <(echo "subjectAltName=DNS:$2") \
        -out "$work/$1.pem" 2>/dev/null
}
certificate slapd ldap.example.invalid
certificate samba dc1.corp.example.invalid

ready() {
    for _ in $(seq 1 60); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; then return; fi
        sleep 0.5
    done
    echo "No server on port $1" >&2
    return 1
}
declare -f root ready > "$work/common"

run() {
    AUTHIKA_DIRECTORY_CONTROL=$work/$1 AUTHIKA_DIRECTORY_ROOTS=$work \
        cargo test --locked -p iam-core --lib \
        "federation::ldap::client::live::$1" -- --ignored --exact
}

# OpenLDAP with 1,100 people, more than two pages, and the default size limit.
suffix=dc=example,dc=invalid
root mkdir -p "$config" "$data"
root cp "$work/root.pem" "$work/slapd.pem" "$work/slapd.key" "$config/"
{
    cat <<LDIF
dn: $suffix
objectClass: dcObject
objectClass: organization
dc: example
o: Synthetic

dn: ou=people,$suffix
objectClass: organizationalUnit
ou: people

dn: ou=groups,$suffix
objectClass: organizationalUnit
ou: groups

dn: cn=reader,$suffix
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: reader
userPassword: reader-pw

LDIF
    for person in alice bob $(seq -f 'user%g' 1 1098); do
        printf 'dn: uid=%s,ou=people,%s\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s\nsn: Test\nuserPassword: synthetic\n\n' \
            "$person" "$suffix" "$person" "$person"
    done
} > "$work/people.ldif"
# Changes are made over a local socket, which needs no DNS entry.
socket=ldapi://${data//\//%2F}%2Fsocket
root tee "$config/slapd.conf" >/dev/null <<CONF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload memberof
pidfile $data/slapd.pid
TLSCACertificateFile $config/root.pem
TLSCertificateFile $config/slapd.pem
TLSCertificateKeyFile $config/slapd.key
security simple_bind=128
localSSF 128
database mdb
suffix $suffix
rootdn cn=admin,$suffix
rootpw admin-pw
directory $data
access to attrs=userPassword by anonymous auth by * none
access to * by dn.exact=cn=reader,$suffix read by * none
overlay memberof
CONF
cat > "$work/slapd" <<E2
#!/usr/bin/env bash
set -euo pipefail
. "$work/common"
admin() { root "\$@" -H $socket -x -D cn=admin,$suffix -w admin-pw >/dev/null; }
case \$1 in
start)
    root slapd -f $config/slapd.conf -h 'ldap://127.0.0.1:3389/ ldaps://127.0.0.1:3636/ $socket' 2>>$work/slapd.log
    ready 3636
    ;;
stop)
    root sh -c 'kill "\$(cat $data/slapd.pid)"'
    for _ in \$(seq 1 40); do root test -e $data/slapd.pid || exit 0; sleep 0.25; done
    exit 1
    ;;
raise-limit)
    "\$0" stop
    root sed -i 's/^directory .*/&\nlimits dn.exact=cn=reader,$suffix size=unlimited/' $config/slapd.conf
    "\$0" start
    ;;
join) printf 'dn: cn=staff,ou=groups,$suffix\nobjectClass: groupOfNames\ncn: staff\nmember: uid=alice,ou=people,$suffix\nmember: uid=bob,ou=people,$suffix\n' | admin ldapadd ;;
leave) printf 'dn: cn=staff,ou=groups,$suffix\nchangetype: modify\ndelete: member\nmember: uid=alice,ou=people,$suffix\n' | admin ldapmodify ;;
delete) admin ldapdelete uid=bob,ou=people,$suffix ;;
esac
E2
chmod 755 "$work/slapd"
root cp "$work/people.ldif" "$config/"
root slapadd -q -f "$config/slapd.conf" -l "$config/people.ldif" 2>>"$work/slapd.log"
"$work/slapd" start
run slapd
"$work/slapd" stop || true

# A Samba domain controller, which implements the Active Directory schema.
domain=DC=corp,DC=example,DC=invalid
root $python /usr/bin/samba-tool domain provision --realm=CORP.EXAMPLE.INVALID --domain=CORP \
    --server-role=dc --dns-backend=NONE --use-rfc2307 --host-name=dc1 --host-ip=127.0.0.1 \
    --adminpass=Synthetic-admin-1 --targetdir="$work/dc" \
    --option="pid directory = $work/dc" --option='interfaces = lo' --option='bind interfaces only = yes' \
    --option='server services = rpc, ldap, kdc, cldap' \
    --option="tls certfile = $work/samba.pem" --option="tls cafile = $work/root.pem" \
    --option="tls keyfile = $work/samba-owned.key" >"$work/samba.log" 2>&1
# Samba refuses a key that other users can read or that root does not own.
root install -m 600 "$work/samba.key" "$work/samba-owned.key"
cat > "$work/samba" <<E2
#!/usr/bin/env bash
set -euo pipefail
. "$work/common"
tool() { root $python /usr/bin/samba-tool "\$@" --configfile=$work/dc/etc/smb.conf >/dev/null; }
case \$1 in
start)
    root samba -D -s $work/dc/etc/smb.conf >>$work/samba.log 2>&1
    ready 636
    ;;
stop)
    pid=\$(root cat $work/dc/samba.pid)
    root kill "\$pid"
    for _ in \$(seq 1 40); do root kill -0 "\$pid" 2>/dev/null || exit 0; sleep 0.25; done
    exit 1
    ;;
disable) tool user disable carol ;;
expire) tool user setexpiry dave --days=0 ;;
leave) tool group removemembers Staff alice ;;
delete) tool user delete bob ;;
esac
E2
chmod 755 "$work/samba"
tool() { root $python /usr/bin/samba-tool "$@" --configfile="$work/dc/etc/smb.conf" >>"$work/samba.log" 2>&1; }
for unit in People Service Groups; do tool ou create "OU=$unit,$domain"; done
for person in alice bob carol dave; do
    tool user create "$person" Synthetic-pw-1 --userou=OU=People
done
tool user create reader Reader-pw-1 --userou=OU=Service
tool group add Staff --groupou=OU=Groups
tool group addmembers Staff alice,bob,carol
"$work/samba" start
run samba
echo 'OpenLDAP and Samba checks passed'
