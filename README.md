# Thusia-JamesMailets

Custom Apache James mailets for Thusia.

## ForwardAsMask
Mail sent to a mask address is forwarded to the user's real inbox through an external
SMTP relay. The relay only sends mail whose `From:` is on our own domain, and receivers
check DMARC against the `From:` domain, so a forward that keeps the original sender's
`From:` is refused.

For every recipient that has a forward mapping (a mask), `ForwardAsMask`:
1. delivers the original, unchanged, to the mask's own Inbox (through the
   `inboxProcessor`, default `mask-inbox`, which has no `RecipientRewriteTable`), so the
   user can log in to the mask and reply as the mask;
2. forwards a copy to the real inbox with:
   - `From: "<name> (<sender address>) via Thusia to <mask>" <fromAddress>` (a no-reply
     address on our domain)
   - `Reply-To:`, `Mail-Reply-To:` and `Mail-Followup-To:` removed, so a reply from the
     real inbox goes to the no-reply address and never reveals the real address
   - envelope sender (MAIL FROM) set to the mask, so bounces land in the mask
   - the original `DKIM-Signature` removed (the rewrite breaks it; the relay re-signs)

Real mailboxes (no forward mapping) are not touched.

**Loop guard:** the mail is stored in the mask's Inbox but not forwarded when its envelope
sender or `From:` is the mask's own forward target (the user's main address, e.g. the main
inbox auto-forwards to the mask), or when its `From:` is our `fromAddress` (one of our own
forwards coming back). Each skip is logged at INFO.

## DmarcCheck
Inbound SPF, DKIM and DMARC check, run before `ForwardAsMask`. Without it, a forged
`From:` would be re-sent from our domain, signed by the relay, and reach the real inbox
looking verified.

For mail received from outside it checks SPF (jSPF), verifies DKIM (jDKIM), looks up the
`From:` domain's DMARC record (falling back to the organisational domain, where `sp=`
applies) and checks alignment (relaxed by default, strict with `adkim=s`/`aspf=s`).

**Zero trust:** only mail whose `From:` domain is authenticated is accepted: a DMARC pass
or, if the domain publishes no DMARC record, an SPF or DKIM pass aligned (relaxed) with
the `From:` domain. Reply-To is never taken as proof. The check runs during the SMTP
session in `DmarcSmtpHook` (port 25), before James answers: `fail` under any policy,
`none` without an aligned pass, and mail without a single valid `From:` are refused with
`550 5.7.1` and a short reason, so the sending server bounces the mail to its own user; `temperror` (DNS
lookup failed) gets `451 4.7.1`, so the sender retries. We never send a bounce ourselves,
since it would go to a possibly forged sender. Each refusal is logged at WARN (logger
`com.thusia.mailets.DmarcSmtpHook`) with the results and the connecting IP.

`DmarcCheck` then adds `Authentication-Results: <authservId>; spf=…; dkim=…; dmarc=pass …`
from the hook's results, removing any incoming `Authentication-Results` that claims our
`authservId`. As a backstop, mail from outside that carries no hook results is checked
again here, and anything that doesn't pass is dropped silently and logged ("backstop; is
DmarcSmtpHook registered?").

Not checked: mail from authenticated users, mail created by mailets, and mail from the
loopback address. jSPF, jDKIM, dnsjava, Guava and James's SMTP hook API are already in the
James image, so they are `provided` dependencies.

## FromHeaderHook
Logged-in users may only send as themselves. Without this check, a user could send as
`admin@`, `noreply@` or another user's mask, and the relay would DKIM-sign the mail for
our domain, so it would pass DMARC at the recipient.

At the end of the SMTP DATA phase, before James answers, mail from a logged-in session is
refused with `550 5.7.1` unless the `From:` header (exactly one address), the `Sender:`
header (if present) and the envelope sender (unless empty) are all the logged-in address,
compared case-insensitively. Each refusal is logged at WARN (logger
`com.thusia.mailets.FromHeaderHook`). Sessions that aren't logged in (inbound mail) are
not touched, and mail created inside James, such as `ForwardAsMask`'s forwards, never
passes through an SMTP hook. The display name is not checked.

## Build
```
mvn package
```
Produces `target/thusia-mailets.jar`. Targets Java 11 to match the `apache/james:jpa-3.8.2`
image; the James libraries are `provided` and not bundled.

## Deploy
Mount the jar into the James container at `/root/extensions-jars/thusia-mailets.jar` and
reference the mailet by its full class name in `mailetcontainer.xml`, in the `transport`
processor before `RecipientRewriteTable`:
```xml
<mailet match="RecipientIsLocal" class="com.thusia.mailets.ForwardAsMask">
    <brandName>Thusia</brandName>
    <inboxProcessor>mask-inbox</inboxProcessor>
    <fromAddress>noreply@example.com</fromAddress>
</mailet>
```
`fromAddress` is required: James will not start the mailet without it.

`DmarcCheck` goes directly before it; `authservId` (normally your domain) is required:
```xml
<mailet match="RecipientIsLocal" class="com.thusia.mailets.DmarcCheck">
    <authservId>example.com</authservId>
</mailet>
```

`DmarcSmtpHook` goes in the port-25 `handlerchain` of `smtpserver.xml`, **before**
`CoreCmdHandlerLoader`:
```xml
<handler class="com.thusia.mailets.DmarcSmtpHook"/>
```

`FromHeaderHook` goes in the `handlerchain` of **every** SMTP server (25, 465, 587), before
`CoreCmdHandlerLoader`. Port 25 needs it too, because it accepts a login without
announcing AUTH:
```xml
<handler class="com.thusia.mailets.FromHeaderHook"/>
```
