package pca

import "testing"

// A host reply line may be up to 64 MiB; a 33 MiB line is past a 32 MiB read cap, so it must still parse.
func TestComponentAcceptsReplyLineOver32MiB(t *testing.T) {
	host, pin := scriptHost(t, "#!/bin/sh\nprintf '{\"done\":7,\"pad\":\"'\n/usr/bin/head -c 34603008 /dev/zero | /usr/bin/tr '\\000' 'a'\necho '\"}'\n")
	table, _ := compTable(t, nil)
	r := RunComponent(table, []byte("x"), ComponentOptions{Fuel: 5, Host: host, ExpectedSHA256: pin})
	if !r.OK || r.Value != 7 {
		t.Fatalf("got %+v", r.Reason)
	}
}
