package runtime

import "testing"

func TestParseInodeProcessMapRetainsPID(t *testing.T) {
	content := "1234 nginx 111\n5678 redis 222\nbadpid worker 333\n"
	got := parseInodeProcessMap(content)
	if got["111"].name != "nginx" || got["111"].pid != 1234 {
		t.Fatalf("nginx pid not retained: %+v", got["111"])
	}
	if got["222"].name != "redis" || got["222"].pid != 5678 {
		t.Fatalf("redis pid not retained: %+v", got["222"])
	}
	if got["333"].name != "worker" || got["333"].hasPID {
		t.Fatalf("unparseable pid must be marked unknown: %+v", got["333"])
	}
	if !got["111"].hasPID || !got["222"].hasPID {
		t.Fatalf("valid pids must be marked known: %+v", got)
	}
}
