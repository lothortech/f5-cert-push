package users

import "strings"

// common is a block list of well-known passwords and the words they are built from, in the folded form
// (lower case, letters and digits only). It is a floor, not a strength meter: the length rule does most of
// the work.
var common = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(commonWords) {
		m[w] = true
	}
	return m
}()

const commonWords = `
password passw0rd p4ssword pass word passwd pwd secret letmein letmein1 welcome welcome1 admin administrator
root toor changeme change me default guest test testing tester demo login logon master manager user username
qwerty qwertyuiop qwertz azerty asdfgh asdfghjkl zxcvbn zxcvbnm iloveyou love princess sunshine monkey dragon
football baseball soccer hockey basketball superman batman spiderman starwars pokemon trustno1 shadow
michael jennifer jessica ashley daniel hunter buster charlie tigger mustang harley ranger killer
summer winter spring autumn january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday
google facebook twitter amazon apple microsoft windows linux ubuntu debian centos redhat oracle cisco juniper
fortinet paloalto checkpoint f5 f5bigip bigip bigip1 loadbalancer lothortech lothor certpush f5certpush
f5cert certificate certificates cert certs ssl tls ssltls https http server servers network networks
firewall router switch internet intranet company corporate enterprise business office home work
abc abcd abcde abcdef abc123 abcabc aaaa bbbb cccc zzzz 123 1234 12345 123456 1234567 12345678 123456789 1234567890
000000 111111 222222 333333 444444 555555 666666 777777 888888 999999 121212 696969 123123 112233 654321
correcthorsebatterystaple thequickbrownfox thequickbrownfoxjumpsoverthelazydog
iloveyou2 ilovemyself ilovemyfamily ihatemyjob nothingtoseehere nopasswordhere
passwordpassword passwordpassword1 mypassword mypassword1 myp4ssword yourpassword newpassword newpassw0rd
temporary temp temp123 temppassword changeit changeme123 defaultpassword adminpassword adminadmin
rootroot rootpassword superuser supersecret topsecret secretpassword sekret
welcometomycompany welcometothecompany welcome123 letmeinplease openup opensesame openbarley
`
