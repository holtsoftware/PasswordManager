#pragma once
#include <QAccessible>
#include <functional>

// On iOS, Qt lists what a screen reader can read once, and keeps that until something is shown, hidden or removed. If
// iOS asks for the list while a page is still being built, the parts that aren't in the window yet are left out, and
// nothing adds them later. So this shows the last new thing to Qt once more when nothing has changed for a moment.
// `forward` is what Qt would have done with an event; tests can replace it.
void refreshAccessibleList(std::function<void(QAccessibleEvent*)> forward = {});
