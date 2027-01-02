// Fills in logins, passkeys and 2FA codes in Safari and other apps, and saves new passkeys. iOS starts this as a program of its own, with little memory, so it has no
// Qt Quick and only the plainest of pages.
#include "fillvaults.h"
#include "keychain_ios.h"
#include "keyseal.h"

#include <QFile>
#include <memory>
#include <vector>

#import <AuthenticationServices/AuthenticationServices.h>
#import <UIKit/UIKit.h>

using namespace Qt::StringLiterals;

@interface AutofillController : ASCredentialProviderViewController <UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate, UITextFieldDelegate>
@end

namespace {

enum class Wanted { Login, Code, Text, NewPasskey }; // with Login, a passkey may be wanted too

QByteArray toQt(NSData* data) { return data ? QByteArray::fromNSData(data) : QByteArray(); }

}

@implementation AutofillController {
    Wanted _wanted;
    FillVaults::PasskeyAsk _ask; // without a site if no passkey is wanted
    std::shared_ptr<FillVaults> _vaults; // only used on _work
    dispatch_queue_t _work;
    QString _url;
    QByteArray _sealed;
    QList<FillVaults::Login> _logins;
    std::vector<std::pair<NSString*, QString FillVaults::Values::*>> _values; // of the chosen item, if the list shows those instead
    QString _chosen;
    int _passkeys; // how many of them, at the start, are there for their passkey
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

- (void)prepareCredentialListForServiceIdentifiers:(NSArray<ASCredentialServiceIdentifier*>*)identifiers
                                 requestParameters:(ASPasskeyCredentialRequestParameters*)parameters
{
    [self prepareCredentialListForServiceIdentifiers:identifiers];
    _ask.site = QString::fromNSString(parameters.relyingPartyIdentifier);
    _ask.clientDataHash = toQt(parameters.clientDataHash);
    for (NSData* credential in parameters.allowedCredentials)
        _ask.credentials << toQt(credential);
}

- (void)prepareOneTimeCodeCredentialListForServiceIdentifiers:(NSArray<ASCredentialServiceIdentifier*>*)identifiers API_AVAILABLE(ios(18.0))
{
    [self prepareCredentialListForServiceIdentifiers:identifiers];
    _wanted = Wanted::Code;
}

// From the menu of any text field. iOS doesn't say which app or website that is in.
- (void)prepareInterfaceForUserChoosingTextToInsert API_AVAILABLE(ios(18.0))
{
    _wanted = Wanted::Text;
}

- (void)prepareInterfaceForPasskeyRegistration:(id<ASCredentialRequest>)registration
{
    _wanted = Wanted::NewPasskey;
    if (![registration isKindOfClass:ASPasskeyCredentialRequest.class])
        return;
    ASPasskeyCredentialRequest* const request = (ASPasskeyCredentialRequest*)registration;
    ASPasskeyCredentialIdentity* const who = (ASPasskeyCredentialIdentity*)request.credentialIdentity;
    if (![request.supportedAlgorithms containsObject:@(ASCOSEAlgorithmIdentifierES256)])
        return; // without a site, it is refused later
    _ask.site = QString::fromNSString(who.relyingPartyIdentifier);
    _ask.clientDataHash = toQt(request.clientDataHash);
    _ask.userId = toQt(who.userHandle);
    _ask.userName = QString::fromNSString(who.userName);
    _url = u"https://"_s + _ask.site;
    if (@available(iOS 18.0, *))
        for (ASAuthorizationPlatformPublicKeyCredentialDescriptor* excluded in request.excludedCredentials)
            _ask.credentials << toQt(excluded.credentialID);
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    if (_asked)
        return;
    _asked = true;
    if (_wanted == Wanted::NewPasskey && _ask.site.isEmpty())
        return [self failWith:ASExtensionErrorCodeFailed];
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
        self->_table.hidden = NO;
        self->_search.hidden = self->_wanted == Wanted::NewPasskey;
        [self showLogins:@""];
    });
}

- (void)showLogins:(NSString*)wanted
{
    const QString text = QString::fromNSString(wanted).trimmed(), url = _url;
    const auto ask = _ask;
    const bool everything = _wanted == Wanted::Text && text.isEmpty(); // nothing tells what it is for
    const bool passkeys = _wanted == Wanted::Login && !_ask.site.isEmpty() && text.isEmpty();
    [self work:^(FillVaults* vaults) {
        const auto keys = passkeys ? vaults->findPasskeys(ask) : QList<FillVaults::Login>();
        const auto found = keys + (everything ? vaults->all() : text.isEmpty() ? vaults->find(url) : vaults->search(text));
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_passkeys = static_cast<int>(keys.size());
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

- (NSInteger)tableView:(UITableView*)table numberOfRowsInSection:(NSInteger)section
{
    return _values.empty() ? _logins.size() + [self firstLogin] : static_cast<NSInteger>(_values.size()) + 1; // the last one goes back
}
// For a new passkey, the first row is for a new item.
- (NSInteger)firstLogin { return _wanted == Wanted::NewPasskey ? 1 : 0; }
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
    if (!_values.empty())
        return @"What should be inserted?";
    if (_search.text.length > 0)
        return nil;
    if (_wanted == Wanted::NewPasskey)
        return (u"Where should the passkey for "_s + _ask.site + (_ask.userName.isEmpty() ? QString() : u" ("_s + _ask.userName + u')') + u" be saved?"_s).toNSString();
    if (_passkeys > 0)
        return (u"For "_s + _ask.site).toNSString();
    if (_wanted == Wanted::Text)
        return @"Choose the item to insert something from. Only continue if you trust this app or website.";
    if (_url.isEmpty())
        return _wanted == Wanted::Code ? @"Search for the login that has the code. Only continue if you trust this app." : @"Search for the login to fill in. Only continue if you trust this app.";
    return _logins.isEmpty() ? @"There is no login for this website. Search for another one only if you trust it." : @"For this website";
}
- (UITableViewCell*)tableView:(UITableView*)table cellForRowAtIndexPath:(NSIndexPath*)path
{
    UITableViewCell* cell = [table dequeueReusableCellWithIdentifier:@"login"]
        ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"login"];
    const NSInteger row = path.row - [self firstLogin];
    if (!_values.empty()) {
        cell.textLabel.text = row < static_cast<NSInteger>(_values.size()) ? _values[row].first : @"Choose another item";
        cell.detailTextLabel.text = nil;
    } else if (row < 0) {
        cell.textLabel.text = @"New item";
        cell.detailTextLabel.text = nil;
    } else if (row < _logins.size()) {
        const auto& login = _logins[row];
        cell.textLabel.text = login.title.toNSString();
        cell.detailTextLabel.text = ((row < _passkeys ? u"Passkey · "_s : QString()) + login.username + (login.username.isEmpty() ? u""_s : u" · "_s) + login.vaultName).toNSString();
    }
    return cell;
}
- (void)tableView:(UITableView*)table didSelectRowAtIndexPath:(NSIndexPath*)path
{
    [table deselectRowAtIndexPath:path animated:YES];
    const NSInteger row = path.row - [self firstLogin];
    if (_busy)
        return;
    if (!_values.empty()) {
        if (row >= static_cast<NSInteger>(_values.size()))
            return [self showValues:{} of:QString()];
        return [self insert:_values[row].second from:_chosen];
    }
    if (row >= _logins.size())
        return;
    _busy = true;
    const QString ref = row < 0 ? QString() : _logins[row].ref;
    if (_wanted == Wanted::NewPasskey)
        return [self createPasskeyIn:ref];
    if (_wanted == Wanted::Code)
        return [self fillCodeFrom:ref];
    if (_wanted == Wanted::Text)
        return [self chooseTextFrom:ref];
    if (row < _passkeys)
        return [self signInWith:ref];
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

- (void)signInWith:(const QString&)chosen
{
    const QString ref = chosen;
    const auto ask = _ask;
    [self work:^(FillVaults* vaults) {
        const auto answer = vaults->signIn(ask, ref);
        ASPasskeyAssertionCredential* credential = answer ? [ASPasskeyAssertionCredential credentialWithUserHandle:answer->userId.toNSData()
            relyingParty:ask.site.toNSString() signature:answer->signature.toNSData() clientDataHash:ask.clientDataHash.toNSData()
            authenticatorData:answer->authenticatorData.toNSData() credentialID:answer->credentialId.toNSData()] : nil;
        if (credential)
            vaults->lock();
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_busy = false;
            if (credential)
                [self.extensionContext completeAssertionRequestWithSelectedPasskeyCredential:credential completionHandler:nil];
            else
                [self say:@"This passkey can't be used."];
        });
    }];
}

- (void)createPasskeyIn:(const QString&)chosen
{
    const QString ref = chosen;
    const auto ask = _ask;
    [self work:^(FillVaults* vaults) {
        FillVaults::PasskeyAnswer answer;
        const pm_status status = vaults->createPasskey(ask, ref, answer);
        ASPasskeyRegistrationCredential* credential = status == PM_OK ? [ASPasskeyRegistrationCredential credentialWithRelyingParty:ask.site.toNSString()
            clientDataHash:ask.clientDataHash.toNSData() credentialID:answer.credentialId.toNSData() attestationObject:answer.attestation.toNSData()] : nil;
        if (credential)
            vaults->lock();
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_busy = false;
            if (credential) {
                [self.extensionContext completeRegistrationRequestWithSelectedPasskeyCredential:credential completionHandler:nil];
            } else if (status == PM_ERR_CONFLICT) {
                if (@available(iOS 18.0, *))
                    [self failWith:ASExtensionErrorCodeMatchedExcludedCredential]; // the website then says that there is one
                else
                    [self say:@"The vault already has a passkey for this account."];
            } else {
                [self say:@"The passkey couldn't be saved."];
            }
        });
    }];
}

- (void)fillCodeFrom:(const QString&)chosen
{
    const QString ref = chosen;
    [self work:^(FillVaults* vaults) {
        const auto values = vaults->values(ref);
        NSString* const code = values && !values->otp.isEmpty() ? values->otp.toNSString() : nil;
        if (code)
            vaults->lock();
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_busy = false;
            if (!code)
                return [self say:@"This login has no 2FA code."];
            if (@available(iOS 18.0, *))
                [self.extensionContext completeOneTimeCodeRequestWithSelectedCredential:[ASOneTimeCodeCredential credentialWithCode:code] completionHandler:nil];
        });
    }];
}

// Asks which of the item's values to insert, in the list.
- (void)chooseTextFrom:(const QString&)chosen
{
    const QString ref = chosen;
    [self.view endEditing:YES];
    [self work:^(FillVaults* vaults) {
        const auto values = vaults->values(ref);
        std::vector<std::pair<NSString*, QString FillVaults::Values::*>> found;
        if (values && !values->username.isEmpty())
            found.emplace_back(@"Username", &FillVaults::Values::username);
        if (values && !values->password.isEmpty())
            found.emplace_back(@"Password", &FillVaults::Values::password);
        if (values && !values->otp.isEmpty())
            found.emplace_back(@"2FA code", &FillVaults::Values::otp);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_busy = false;
            if (found.empty())
                return [self say:@"This item has nothing to insert."];
            [self showValues:found of:ref];
        });
    }];
}

// Without values, it shows the items again.
- (void)showValues:(const std::vector<std::pair<NSString*, QString FillVaults::Values::*>>&)values of:(const QString&)ref
{
    _values = values;
    _chosen = ref;
    _search.hidden = !values.empty();
    [_table reloadData];
}

// Reads it again, because a 2FA code may have changed in the meantime.
// In the simulator, iOS often says that it took the text, but never puts it in the field. Asking in an alert or in the list,
// and waiting a second, made no clear difference.
- (void)insert:(QString FillVaults::Values::*)value from:(const QString&)chosen
{
    const QString ref = chosen;
    _busy = true; // it can only be given once
    [self work:^(FillVaults* vaults) {
        const auto values = vaults->values(ref);
        NSString* const text = values && !((*values).*value).isEmpty() ? ((*values).*value).toNSString() : nil;
        if (text)
            vaults->lock();
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!text) {
                self->_busy = false;
                return [self say:@"This can't be inserted."];
            }
            if (@available(iOS 18.0, *))
                [self.extensionContext completeRequestWithTextToInsert:text completionHandler:^(BOOL expired) {
                    NSLog(@"Gave iOS the text to insert%s", expired ? ", but it had already stopped waiting" : "");
                }];
        });
    }];
}

- (void)say:(NSString*)text
{
    UIAlertController* const alert = [UIAlertController alertControllerWithTitle:text message:nil preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)failWith:(ASExtensionErrorCode)code
{
    [self work:^(FillVaults* vaults) { vaults->lock(); }];
    [self.extensionContext cancelRequestWithError:[NSError errorWithDomain:ASExtensionErrorDomain code:code userInfo:nil]];
}

- (void)cancel
{
    [self failWith:ASExtensionErrorCodeUserCanceled];
}

// Leaving it locks it, whichever way that happens.
- (void)viewDidDisappear:(BOOL)animated
{
    [super viewDidDisappear:animated];
    [self work:^(FillVaults* vaults) { vaults->lock(); }];
}

@end
