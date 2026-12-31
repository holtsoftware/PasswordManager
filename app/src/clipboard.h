#pragma once
#include <QObject>
#include <QTimer>

// Copies secrets so that they don't stay around: hidden from clipboard history, and cleared later.
class Clipboard : public QObject {
    Q_OBJECT
public:
    explicit Clipboard(QObject* parent = nullptr);
    ~Clipboard() override;
    void copySecret(const QString& text);
    void copy(const QString& text);
    void clearSecret(); // only if it is still ours

private:
    QTimer timer_;
    QByteArray copied_; // a hash, to recognize our own text
};
