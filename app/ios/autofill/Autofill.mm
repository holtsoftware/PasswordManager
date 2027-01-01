// Fills in logins in Safari and other apps. iOS starts this as a program of its own, with little memory, so it has no
// Qt Quick and only the plainest of pages.
#include "fillvaults.h"
#include "keychain_ios.h"
#include "keyseal.h"

#include <QFile>
#include <memory>

#import <AuthenticationServices/AuthenticationServices.h>
#import <UIKit/UIKit.h>

using namespace Qt::StringLiterals;

@interface AutofillController : ASCredentialProviderViewController <UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate, UITextFieldDelegate>
@end

@implementation AutofillController {
    std::shared_ptr<FillVaults> _vaults; // only used on _work
    dispatch_queue_t _work;
    QString _url;
    QByteArray _sealed;
    QList<FillVaults::Login> _logins;
    bool _unlocked, _busy, _asked;
    UILabel* _message;
    UITextField* _password;
    UIButton* _unlock;
    UIButton* _face;
    UIStackView* _lockedPage;
    UISearchBar* _search;
    UITableView* _table;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    _work = dispatch_queue_create("vaults", DISPATCH_QUEUE_SERIAL);
    self.view.backgroundColor = UIColor.systemBackgroundColor;

    UINavigationBar* bar = [[UINavigationBar alloc] init];
    UINavigationItem* title = [[UINavigationItem alloc] initWithTitle:@"Password Manager"];
    title.leftBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemCancel target:self action:@selector(cancel)];
    bar.items = @[title];

    _message = [[UILabel alloc] init];
    _message.numberOfLines = 0;
    _message.textAlignment = NSTextAlignmentCenter;
    _password = [[UITextField alloc] init];
    _password.secureTextEntry = YES;
    _password.borderStyle = UITextBorderStyleRoundedRect;
    _password.placeholder = @"Master password";
    _password.autocorrectionType = UITextAutocorrectionTypeNo;
    _password.autocapitalizationType = UITextAutocapitalizationTypeNone;
    _password.returnKeyType = UIReturnKeyGo;
    _password.delegate = self;
    _unlock = [UIButton buttonWithConfiguration:UIButtonConfiguration.filledButtonConfiguration primaryAction:nil];
    [_unlock setTitle:@"Unlock" forState:UIControlStateNormal];
    [_unlock addTarget:self action:@selector(unlockWithPassword) forControlEvents:UIControlEventTouchUpInside];
    _face = [UIButton buttonWithConfiguration:UIButtonConfiguration.tintedButtonConfiguration primaryAction:nil];
    [_face setTitle:@"Unlock with Face ID or Touch ID" forState:UIControlStateNormal];
    [_face addTarget:self action:@selector(unlockWithFace) forControlEvents:UIControlEventTouchUpInside];
    _face.hidden = YES;
    _lockedPage = [[UIStackView alloc] initWithArrangedSubviews:@[_message, _password, _unlock, _face]];
    _lockedPage.axis = UILayoutConstraintAxisVertical;
    _lockedPage.spacing = 12;

    _search = [[UISearchBar alloc] init];
    _search.placeholder = @"Search";
    _search.autocapitalizationType = UITextAutocapitalizationTypeNone;
    _search.delegate = self;
    _search.hidden = YES;
    _table = [[UITableView alloc] init];
    _table.dataSource = self;
    _table.delegate = self;
    _table.hidden = YES;
    _table.estimatedSectionHeaderHeight = 60;
    _table.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;

    UILayoutGuide* area = self.view.safeAreaLayoutGuide;
    for (UIView* v in @[bar, _lockedPage, _search, _table]) {
        v.translatesAutoresizingMaskIntoConstraints = NO;
        [self.view addSubview:v];
        const CGFloat margin = v == _lockedPage ? 24 : 0;
        [v.leadingAnchor constraintEqualToAnchor:area.leadingAnchor constant:margin].active = YES;
        [v.trailingAnchor constraintEqualToAnchor:area.trailingAnchor constant:-margin].active = YES;
    }
    [NSLayoutConstraint activateConstraints:@[
        [bar.topAnchor constraintEqualToAnchor:area.topAnchor],
        [_lockedPage.topAnchor constraintEqualToAnchor:bar.bottomAnchor constant:24],
        [_search.topAnchor constraintEqualToAnchor:bar.bottomAnchor],
        [_table.topAnchor constraintEqualToAnchor:_search.bottomAnchor],
        [_table.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
    ]];
}

// iOS says which website or app it is for. That can't be made up by the page.
- (void)prepareCredentialListForServiceIdentifiers:(NSArray<ASCredentialServiceIdentifier*>*)identifiers
{
    if (ASCredentialServiceIdentifier* first = identifiers.firstObject) {
        const QString text = QString::fromNSString(first.identifier);
        _url = first.type == ASCredentialServiceIdentifierTypeDomain ? u"https://"_s + text : text;
    }
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    if (_asked)
        return;
    _asked = true;
    [self work:^(FillVaults* vaults) {
        const QByteArray sealed = vaults->isEmpty() ? QByteArray() : keychain::read(vaults->sealedKeyName());
        const auto key = SealedKey::fromBytes(sealed);
        const bool empty = vaults->isEmpty(), face = key && key->usable();
        NSString* const name = vaults->name().toNSString();
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_password.hidden = self->_unlock.hidden = empty;
            self->_message.text = empty ? @"There is no vault on this device yet. Open the Password Manager app first, and create one." : name;
            self->_face.hidden = !face;
            if (face) {
                self->_sealed = sealed;
                [self unlockWithFace];
            } else if (!empty) {
                [self->_password becomeFirstResponder];
            }
        });
    }];
}

- (void)work:(void (^)(FillVaults*))block
{
    dispatch_async(_work, ^{
        if (!self->_vaults) {
            const QString shared = groupFolderOnIos() + u"/PasswordManager"_s;
            QFile file(shared + u"/autofill.json"_s);
            const QByteArray list = file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
            NSURL* own = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject;
            self->_vaults = std::make_shared<FillVaults>(list, shared + u"/Vaults"_s, QString::fromNSString(own.path) + u"/autofill"_s);
        }
        block(self->_vaults.get());
    });
}

- (void)setBusy:(bool)busy
{
    _busy = busy;
    _unlock.enabled = _face.enabled = _password.enabled = !busy;
}

- (void)unlockWithPassword
{
    if (_busy || _password.text.length == 0)
        return;
    const QString password = QString::fromNSString(_password.text);
    _password.text = @"";
    [self setBusy:true];
    [self work:^(FillVaults* vaults) {
        QByteArray key = keychain::read(vaults->secretKeyName());
        const pm_status status = key.isEmpty() ? pm_status(PM_ERR_NOT_FOUND) : vaults->unlock(password, key);
        wipe(key);
        [self unlockedWith:status];
    }];
}

- (void)unlockWithFace
{
    if (_busy)
        return;
    [self setBusy:true];
    const QByteArray sealed = _sealed;
    [self work:^(FillVaults* vaults) {
        const auto key = SealedKey::fromBytes(sealed);
        QByteArray signature = key ? keychain::sign(key->challenge, false, @"Fill in a login") : QByteArray();
        if (signature.isEmpty()) { // refused
            dispatch_async(dispatch_get_main_queue(), ^{ [self setBusy:false]; });
            return;
        }
        const pm_status status = vaults->unlockWithSignature(sealed, signature);
        wipe(signature);
        [self unlockedWith:status];
    }];
}

- (void)unlockedWith:(pm_status)status
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [self setBusy:false];
        if (status != PM_OK) {
            self->_message.text = status == PM_ERR_WRONG_CREDENTIALS ? @"That didn't open the vault. Try your master password."
                                                                     : @"The vault can't be opened. Open the Password Manager app and unlock it there once.";
            return;
        }
        self->_unlocked = true;
        [self.view endEditing:YES];
        self->_lockedPage.hidden = YES;
        self->_search.hidden = self->_table.hidden = NO;
        [self showLogins:@""];
    });
}

- (void)showLogins:(NSString*)wanted
{
    const QString text = QString::fromNSString(wanted).trimmed(), url = _url;
    [self work:^(FillVaults* vaults) {
        const auto found = text.isEmpty() ? vaults->find(url) : vaults->search(text);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_logins = found;
            [self->_table reloadData];
        });
    }];
}

- (void)searchBar:(UISearchBar*)bar textDidChange:(NSString*)text { [self showLogins:text]; }
- (BOOL)textFieldShouldReturn:(UITextField*)field
{
    [self unlockWithPassword];
    return NO;
}

- (NSInteger)tableView:(UITableView*)table numberOfRowsInSection:(NSInteger)section { return _logins.size(); }
// In a view of our own, because iOS cuts off a plain title after one line.
- (UIView*)tableView:(UITableView*)table viewForHeaderInSection:(NSInteger)section
{
    NSString* const text = [self hint];
    if (!text)
        return nil;
    UITableViewHeaderFooterView* header = [[UITableViewHeaderFooterView alloc] initWithReuseIdentifier:nil];
    UILabel* label = [[UILabel alloc] init];
    label.text = text;
    label.numberOfLines = 0;
    label.font = [UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline];
    label.textColor = UIColor.secondaryLabelColor;
    label.translatesAutoresizingMaskIntoConstraints = NO;
    [header.contentView addSubview:label];
    UILayoutGuide* area = header.contentView.layoutMarginsGuide;
    [NSLayoutConstraint activateConstraints:@[
        [label.leadingAnchor constraintEqualToAnchor:area.leadingAnchor],
        [label.trailingAnchor constraintEqualToAnchor:area.trailingAnchor],
        [label.topAnchor constraintEqualToAnchor:area.topAnchor],
        [label.bottomAnchor constraintEqualToAnchor:area.bottomAnchor],
    ]];
    return header;
}
- (CGFloat)tableView:(UITableView*)table heightForHeaderInSection:(NSInteger)section
{
    return [self hint] ? UITableViewAutomaticDimension : 0;
}
- (NSString*)hint
{
    if (_search.text.length > 0)
        return nil;
    if (_url.isEmpty())
        return @"Search for the login to fill in. Only continue if you trust this app.";
    return _logins.isEmpty() ? @"There is no login for this website. Search for another one only if you trust it." : @"For this website";
}
- (UITableViewCell*)tableView:(UITableView*)table cellForRowAtIndexPath:(NSIndexPath*)path
{
    UITableViewCell* cell = [table dequeueReusableCellWithIdentifier:@"login"]
        ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"login"];
    if (path.row < _logins.size()) {
        const auto& login = _logins[path.row];
        cell.textLabel.text = login.title.toNSString();
        cell.detailTextLabel.text = (login.username + (login.username.isEmpty() ? u""_s : u" · "_s) + login.vaultName).toNSString();
    }
    return cell;
}
- (void)tableView:(UITableView*)table didSelectRowAtIndexPath:(NSIndexPath*)path
{
    [table deselectRowAtIndexPath:path animated:YES];
    if (_busy || path.row >= _logins.size())
        return;
    _busy = true;
    const QString ref = _logins[path.row].ref;
    [self work:^(FillVaults* vaults) {
        const auto values = vaults->values(ref);
        ASPasswordCredential* credential = values ? [ASPasswordCredential credentialWithUser:values->username.toNSString()
                                                                                    password:values->password.toNSString()] : nil;
        if (credential)
            vaults->lock();
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_busy = false;
            if (credential)
                [self.extensionContext completeRequestWithSelectedCredential:credential completionHandler:nil];
        });
    }];
}

- (void)cancel
{
    [self work:^(FillVaults* vaults) { vaults->lock(); }];
    [self.extensionContext cancelRequestWithError:[NSError errorWithDomain:ASExtensionErrorDomain code:ASExtensionErrorCodeUserCanceled userInfo:nil]];
}

// Leaving it locks it, whichever way that happens.
- (void)viewDidDisappear:(BOOL)animated
{
    [super viewDidDisappear:animated];
    [self work:^(FillVaults* vaults) { vaults->lock(); }];
}

@end
