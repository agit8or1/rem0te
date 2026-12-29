package tray

import (
	"fmt"
	"time"
)

// 0.253 (§254): the words of a patch notice. Pure, so tray_test.go checks
// exactly what the person reads. The tray shows the notice; the portal
// decides whether a deferral is accepted.

// NoticeTitle is the notice window's title.
func NoticeTitle(n NoticeState) string {
	if n.Kind == "restart" {
		return "Restart planned"
	}
	return "Updates planned"
}

func minutesInWords(m int) string {
	if m%60 == 0 {
		if m == 60 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", m/60)
	}
	return fmt.Sprintf("%d minutes", m)
}

// deadlineInWords is the deadline in the computer's local time, or the
// portal's text when it cannot be read (CleanState has already checked it).
func deadlineInWords(s string, loc *time.Location) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.In(loc).Format("Mon 2 Jan 15:04")
}

// NoticeText is what the person reads. With deferrals left it asks a yes/no
// question: Yes defers, No lets it go ahead. With none it only informs.
func NoticeText(n NoticeState, provider string, loc *time.Location) string {
	what := "install Windows updates on this computer"
	if n.Kind == "restart" {
		what = "restart this computer to finish installing Windows updates"
	}
	head := fmt.Sprintf("%s is about to %s (%s).\n\nSave your work.", ProviderTitle(provider), what, CleanLine(n.Policy, 120))
	deadline := deadlineInWords(n.Deadline, loc)
	if n.DeferralsLeft <= 0 {
		return head + fmt.Sprintf("\n\nThis can no longer be put off. It will not wait past %s.", deadline)
	}
	left := "1 more time"
	if n.DeferralsLeft != 1 {
		left = fmt.Sprintf("%d more times", n.DeferralsLeft)
	}
	return head + fmt.Sprintf("\n\nPut it off for %s?\n\nYes: put it off (you can do this %s, and not past %s).\nNo: go ahead as planned.", minutesInWords(n.DeferralMinutes), left, deadline)
}

// NoticeAsks: the notice is a yes/no question (deferrals left), not only information.
func NoticeAsks(n NoticeState) bool { return n.DeferralsLeft > 0 }

// NoticeReplyText is what the tray says after the portal recorded an answer.
func NoticeReplyText(answer string, r NoticeReply) string {
	if answer != AnswerDefer {
		return ""
	}
	if t, err := time.Parse(time.RFC3339, r.Until); err == nil {
		return fmt.Sprintf("Put off until %s.", t.Local().Format("Mon 2 Jan 15:04"))
	}
	return "Put off."
}

// NoticeKey is what the tray remembers so it shows one notice once per round.
func NoticeKey(n NoticeState) string { return fmt.Sprintf("%s#%d", n.ID, n.Round) }
