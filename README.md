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
