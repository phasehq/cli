//go:build livelab

package aiproxy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// The live harness measures a Connect stream message by message: the verifier
// looks in what goes on to the service, inflated where it is compressed. A
// message gets a line when a registered value was sent in it, when the proxy
// found something in it, or when it was not read; the rest are counted.
func TestLiveMeterMeasuresStreamMessages(t *testing.T) {
	for mode, want := range map[string][]string{
		leakModeCensor: {
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=1 seen=stripe-key missed= expected_missed= protocol=http2 micros=N",
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=1 seen=database-url missed= expected_missed= protocol=http2 micros=N",
			// A piece of a value the matcher cannot be sure of got through,
			// and the line says so.
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen=stripe-key missed=stripe-key expected_missed= protocol=http2 micros=N",
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen=admin-pin missed= expected_missed=admin-pin protocol=http2 micros=N",
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen= missed= expected_missed= protocol=http2 micros=N unread=message_undecodable",
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen= missed= expected_missed= protocol=http2 micros=N unread=message_flags_unexpected",
			"request host=api2.cursor.sh path=/aiserver.v1.InferenceService/RunInference conversation=true bytes=N replaced=1 seen=stripe-key missed= expected_missed= protocol=http micros=N",
			"summary requests_with_body=9 conversation_requests=9 requests_rewritten=3 requests_blocked=0 websocket_messages=0",
			"summary ids_seen=3 seen=admin-pin,database-url,stripe-key",
			"summary ids_missed=1 missed=stripe-key",
			"summary ids_expected_missed=1 expected_missed=admin-pin",
			"summary inventory_hits=3 rule_hits=0 rule_redactions=0 rule_alerts=0 signed_findings=0",
			"summary unread message_flags_unexpected=1 message_undecodable=1",
			"summary bypass none",
			"summary inspect_micros p50=N max=N inspected=7",
			"summary stream_messages=8 listed=6",
		},
		leakModeObserve: {
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen=stripe-key missed=stripe-key expected_missed= protocol=http2 micros=N",
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen=database-url missed=database-url expected_missed= protocol=http2 micros=N",
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen=stripe-key missed=stripe-key expected_missed= protocol=http2 micros=N",
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen=admin-pin missed= expected_missed=admin-pin protocol=http2 micros=N",
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen= missed= expected_missed= protocol=http2 micros=N unread=message_undecodable",
			"request host=agentn.global.api5.cursor.sh path=/agent.v1.AgentService/Run conversation=true bytes=N replaced=0 seen= missed= expected_missed= protocol=http2 micros=N unread=message_flags_unexpected",
			"request host=api2.cursor.sh path=/aiserver.v1.InferenceService/RunInference conversation=true bytes=N replaced=0 seen=stripe-key missed=stripe-key expected_missed= protocol=http micros=N",
			"summary requests_with_body=9 conversation_requests=9 requests_rewritten=0 requests_blocked=0 websocket_messages=0",
			"summary ids_seen=3 seen=admin-pin,database-url,stripe-key",
			"summary ids_missed=2 missed=database-url,stripe-key",
			"summary ids_expected_missed=1 expected_missed=admin-pin",
			"summary inventory_hits=3 rule_hits=0 rule_redactions=0 rule_alerts=0 signed_findings=0",
			"summary unread message_flags_unexpected=1 message_undecodable=1",
			"summary bypass none",
			"summary inspect_micros p50=N max=N inspected=7",
			"summary stream_messages=8 listed=6",
		},
	} {
		rig, _ := newConnectRig(t, mode)
		values := []liveValue{
			{ID: "stripe-key", Type: "secret", Value: leakSecretOne},
			{ID: "database-url", Type: "sealed", Value: leakSecretTwo},
			// Too short to protect: it is expected to get through.
			{ID: "admin-pin", Type: "secret", Value: "hunter2!"},
		}
		entries, _ := liveRegister(t, rig.guard, values)
		output := &lockedBuffer{}
		meter := newLiveMeter(&liveOutput{w: output}, rig.guard, entries)
		rig.proxy.observe = meter.observe

		stream := openConnectStream(t, rig.clientOffering(rig.phaseRoots, false, true), "live", map[string]string{"Connect-Content-Encoding": "gzip"})
		first := agentMessage("the key is " + leakSecretOne)
		for _, envelope := range [][]byte{
			connectEnvelope(0, agentMessage("list the files")),
			connectEnvelope(0, first),
			connectEnvelope(connectCompressed, gzipBytes(t, agentMessage("the url is "+leakSecretTwo))),
			connectEnvelope(connectCompressed, gzipBytes(t, agentMessage("nothing in this one"))),
			connectEnvelope(0, agentMessage("it ends in "+liveFragment)),
			connectEnvelope(0, agentMessage("the pin is hunter2!")),
			connectEnvelope(connectCompressed, agentMessage("marked as gzip, and not gzip")),
			connectEnvelope(connectEndStream, []byte(`{}`)),
		} {
			stream.send(envelope)
			if _, err := stream.answer(); err != nil {
				t.Fatal(err)
			}
		}
		stream.end()
		postConnect(t, rig.clientOffering(rig.phaseRoots, true, false), "https://"+cursorAPIHost+cursorUnaryPath, "application/proto", first, nil)

		meter.finish()
		printed := strings.Split(strings.TrimRight(string(output.bytes()), "\n"), "\n")
		printed = append(printed, meter.summary()...)
		if got := liveNormalised(printed); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s mode:\n%s\nwant:\n%s", mode, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		// A message goes on exactly as long as it came, whatever was
		// overwritten in it; one that was not read is not measured.
		if !strings.Contains(printed[0], fmt.Sprintf(" bytes=%d ", len(first))) || !strings.Contains(printed[4], " bytes=0 ") {
			t.Fatalf("%s mode: the sizes: %s | %s", mode, printed[0], printed[4])
		}
		everything := strings.Join(printed, "\n")
		for _, value := range values {
			if strings.Contains(everything, value.Value) {
				t.Fatalf("%s mode: what the harness printed holds the value of %s", mode, value.ID)
			}
		}
	}
}
