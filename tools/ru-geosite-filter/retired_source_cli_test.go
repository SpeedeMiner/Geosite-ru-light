package main

import "testing"

func TestP0RetirementArgumentOrder(t *testing.T) {
	if buildArgCount != 16 || argKirill != 5 || argDigne != 6 || argDavoyan != 7 ||
		argManifest != 8 || argReport != 14 || argOutput != 15 {
		t.Fatal("unexpected post-retirement build argument contract")
	}
}
