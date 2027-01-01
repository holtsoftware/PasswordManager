#include "accessiblerefresh.h"

#include <QCoreApplication>
#include <QPointer>
#include <QTimer>

using namespace std::chrono_literals;

namespace {

std::function<void(QAccessibleEvent*)> forwardEvent;
QPointer<QObject> lastShown;
QPointer<QTimer> settled;

void onEvent(QAccessibleEvent* event)
{
    forwardEvent(event);
    if (event->type() != QAccessible::ObjectCreated && event->type() != QAccessible::ObjectShow)
        return;
    if (event->object())
        lastShown = event->object();
    if (settled)
        settled->start();
}

// Qt has no public way to pass an event on, other than without a handler.
void passOn(QAccessibleEvent* event)
{
    if (event->type() == QAccessible::TableModelChanged)
        return; // Qt has already handled it, and would do so twice. iOS ignores it.
    QAccessible::installUpdateHandler(nullptr);
    QAccessible::updateAccessibility(event);
    QAccessible::installUpdateHandler(onEvent);
}

} // namespace

void refreshAccessibleList(std::function<void(QAccessibleEvent*)> forward)
{
    forwardEvent = forward ? std::move(forward) : passOn;
    delete settled;
    settled = new QTimer(QCoreApplication::instance());
    settled->setSingleShot(true);
    settled->setInterval(700ms);
    QObject::connect(settled, &QTimer::timeout, settled, [] {
        if (!lastShown || !QAccessible::isActive())
            return;
        QAccessibleEvent again(lastShown, QAccessible::ObjectShow);
        forwardEvent(&again); // not onEvent, which would start this over
    });
    QAccessible::installUpdateHandler(onEvent);
}
