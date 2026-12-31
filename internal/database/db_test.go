package database

import (
	"reflect"
	"testing"
)

func TestSplitStatementsIgnoresSemicolonsInStringsAndComments(t *testing.T) {
	body := `
-- comment; still comment
CREATE TABLE a (id INTEGER);
INSERT INTO a VALUES ('x;y'), ('it''s;ok');
/* block; comment */
CREATE TABLE b (value TEXT DEFAULT "a;b");
`
	got := splitStatements(body)
	want := []string{
		"CREATE TABLE a (id INTEGER)",
		"INSERT INTO a VALUES ('x;y'), ('it''s;ok')",
		"CREATE TABLE b (value TEXT DEFAULT \"a;b\")",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("splitStatements() = %#v, want %#v", got, want)
	}
}
