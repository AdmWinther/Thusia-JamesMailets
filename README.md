# Thusia-JamesMailets

Custom Apache James mailets for Thusia.

## ForwardAsMask
Mail sent to a mask address is forwarded to the user's real inbox through an external
SMTP relay. The relay only sends mail whose `From:` is on our own domain, and receivers
check DMARC against the `From:` domain, so a forward that keeps the original sender's
`From:` is refused.

For every recipient that has a forward mapping (a mask), `ForwardAsMask` makes a copy with:
- `From: "<original name> via Thusia" <mask>`
- envelope sender (MAIL FROM) set to the mask
- `Reply-To:` set to the original sender, unless one is already present
- the original `DKIM-Signature` removed (the rewrite breaks it; the relay re-signs)

Real mailboxes (no forward mapping) are not touched. v1 is receive-only: replying from
the real inbox goes directly to the original sender and reveals the real address.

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
</mailet>
```
