package cmd

// The tests of what phase up says were written with the Mac's words, and check the
// sentences around them. They run here with those words, as they do on Linux.
func init() {
	upWords = upWordsFor("darwin")
	upCmd.Long = upLong(upWords)
}
