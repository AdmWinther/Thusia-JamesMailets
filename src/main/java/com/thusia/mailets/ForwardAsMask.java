package com.thusia.mailets;

import java.io.UnsupportedEncodingException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import javax.inject.Inject;
import javax.mail.Address;
import javax.mail.MessagingException;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;

import org.apache.james.core.MailAddress;
import org.apache.james.rrt.api.RecipientRewriteTable;
import org.apache.james.rrt.lib.Mapping;
import org.apache.mailet.Mail;
import org.apache.mailet.base.GenericMailet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Delivers mail addressed to a forwarding mask to the mask's own Inbox, unchanged, and
 * forwards a rewritten copy under our own domain.
 *
 * <p>For every recipient that has a forward mapping (a mask), the original is first sent,
 * unchanged, to the {@code inboxProcessor} (default {@code mask-inbox}), which delivers it
 * locally without RecipientRewriteTable. The user can log in to the mask and reply from
 * there. Then a copy of the mail is made with
 * {@code From: "Name (sender@address) via Thusia to mask" <fromAddress>} (a no-reply
 * address on our domain), all reply headers removed, and the mask as envelope sender
 * (bounces land in the mask). Real mailboxes (no forward mapping) are left untouched.
 *
 * <p>Replying from the real inbox therefore goes to the no-reply address, never to the
 * original sender, so the real address is not revealed. To answer, the user replies from
 * the mask mailbox.
 *
 * <p>Loop guard: a mail is stored in the mask's Inbox but <b>not</b> forwarded when
 * <ul>
 *   <li>its envelope sender or {@code From:} is one of the mask's own forward targets
 *       (the user's main address), e.g. the main inbox auto-forwards to the mask, or the
 *       user writes to their own mask; or</li>
 *   <li>its {@code From:} is our {@code fromAddress}: one of our own forwards coming back,
 *       e.g. through a provider whose forwarding rewrites the envelope sender.</li>
 * </ul>
 *
 * <p>Place it in the {@code transport} processor, before {@code RecipientRewriteTable}:
 * <pre>
 * &lt;mailet match="RecipientIsLocal" class="com.thusia.mailets.ForwardAsMask"&gt;
 *     &lt;brandName&gt;Thusia&lt;/brandName&gt;
 *     &lt;inboxProcessor&gt;mask-inbox&lt;/inboxProcessor&gt;
 *     &lt;fromAddress&gt;noreply@example.com&lt;/fromAddress&gt;  (required)
 * &lt;/mailet&gt;
 * </pre>
 */
public class ForwardAsMask extends GenericMailet {
    private static final Logger LOGGER = LoggerFactory.getLogger(ForwardAsMask.class);
    private final RecipientRewriteTable rrt;
    private String brand;
    private String inboxProcessor;
    private MailAddress fromAddress;

    @Inject
    public ForwardAsMask(RecipientRewriteTable rrt) {
        this.rrt = rrt;
    }

    @Override
    public void init() throws MessagingException {
        brand = getInitParameter("brandName", "Thusia");
        inboxProcessor = getInitParameter("inboxProcessor", "mask-inbox");
        String from = getInitParameter("fromAddress");
        if (from == null || from.isBlank()) {
            throw new MessagingException("ForwardAsMask: the fromAddress parameter is required");
        }
        fromAddress = new MailAddress(from.trim());
    }

    @Override
    public void service(Mail mail) throws MessagingException {
        if (!mail.hasSender()) {
            return; // leave bounces alone
        }
        if (getMailetContext().isLocalServer(mail.getSender().getDomain())) {
            // Sender already on our domain: either a local user (From: is already ours)
            // or a copy this mailet produced, whose envelope sender is the mask.
            // This is the loop guard.
            return;
        }

        // Each mask with its forward targets (the user's main address).
        Map<MailAddress, Set<String>> masks = new LinkedHashMap<>();
        for (MailAddress rcpt : mail.getRecipients()) {
            Set<String> targets = forwardTargets(rcpt);
            if (!targets.isEmpty()) {
                masks.put(rcpt, targets);
            }
        }
        if (masks.isEmpty()) {
            return; // real mailboxes: untouched
        }

        // 1. The original, unchanged, into each mask's own Inbox. It goes to a processor
        //    without RecipientRewriteTable, so it is stored rather than forwarded again.
        List<MailAddress> maskList = new ArrayList<>(masks.keySet());
        getMailetContext().sendMail(mail.getSender(), maskList, mail.getMessage(), inboxProcessor);

        // 2. One rewritten copy per mask, so each carries its own From:, except where
        //    forwarding would send the mail back to where it came from (loop guard).
        String envelope = mail.getSender().asString().toLowerCase(Locale.ROOT);
        String from = fromHeaderAddress(mail.getMessage());
        boolean ownForwardBack = fromAddress.asString().equalsIgnoreCase(from);
        for (Map.Entry<MailAddress, Set<String>> entry : masks.entrySet()) {
            MailAddress mask = entry.getKey();
            if (ownForwardBack) {
                LOGGER.info("Not forwarding mail for {}: it is one of our own forwards coming back", mask.asString());
                continue;
            }
            if (entry.getValue().contains(envelope) || (from != null && entry.getValue().contains(from))) {
                LOGGER.info("Not forwarding mail for {}: sent by its own main address", mask.asString());
                continue;
            }
            // Keep the original Message-ID: saveChanges() on a plain MimeMessage would
            // replace it (breaking threading and exposing the container hostname).
            MimeMessage copy = new MimeMessage(mail.getMessage()) {
                @Override
                protected void updateMessageID() throws MessagingException {
                    if (getHeader("Message-ID") == null) {
                        super.updateMessageID(); // only if the original had none
                    }
                }
            };
            rewriteHeaders(copy, mask);
            // New mail with the mask as envelope sender (MAIL FROM); re-enters the chain
            getMailetContext().sendMail(mask, List.of(mask), copy);
        }

        List<MailAddress> rest = new ArrayList<>(mail.getRecipients());
        rest.removeAll(maskList);
        if (rest.isEmpty()) {
            mail.setState(Mail.GHOST);
        } else {
            mail.setRecipients(rest);
        }
    }

    // The forward targets of a recipient (lower case); empty if it is not a forwarding mask.
    private Set<String> forwardTargets(MailAddress rcpt) {
        try {
            return rrt.getResolvedMappings(rcpt.getLocalPart(), rcpt.getDomain(),
                            EnumSet.of(Mapping.Type.Forward))
                    .asStream()
                    .map(Mapping::asMailAddress)
                    .flatMap(Optional::stream)
                    .map(a -> a.asString().toLowerCase(Locale.ROOT))
                    .collect(Collectors.toSet());
        } catch (Exception e) {
            LOGGER.warn("Mapping lookup failed for {}: {}", rcpt.asString(), e.getMessage());
            return Set.of(); // fail safe: leave the mail as is
        }
    }

    // The single From: address (lower case), or null.
    private static String fromHeaderAddress(MimeMessage msg) {
        try {
            Address[] from = msg.getFrom();
            if (from == null || from.length != 1 || !(from[0] instanceof InternetAddress)) {
                return null;
            }
            String address = ((InternetAddress) from[0]).getAddress();
            return address == null ? null : address.trim().toLowerCase(Locale.ROOT);
        } catch (MessagingException e) {
            return null;
        }
    }

    private void rewriteHeaders(MimeMessage msg, MailAddress mask) throws MessagingException {
        Address[] from = msg.getFrom();
        InternetAddress original = (from != null && from.length > 0 && from[0] instanceof InternetAddress)
                ? (InternetAddress) from[0] : null;
        // "John Doe (john@example.org) via Thusia to mask@our.domain"
        String sender = original == null ? "Unknown sender"
                : (original.getPersonal() != null && !original.getPersonal().isBlank())
                    ? original.getPersonal() + " (" + original.getAddress() + ")"
                    : original.getAddress();
        String display = sender + " via " + brand + " to " + mask.asString();
        try {
            msg.setFrom(new InternetAddress(fromAddress.asString(), display, "UTF-8"));
        } catch (UnsupportedEncodingException e) {
            throw new MessagingException("Cannot encode From display name", e);
        }
        // Replies from the real inbox go to the no-reply From:, never to the original
        // sender, so the real address is not revealed.
        msg.removeHeader("Reply-To");
        msg.removeHeader("Mail-Reply-To");
        msg.removeHeader("Mail-Followup-To");
        msg.removeHeader("Sender");
        msg.removeHeader("DKIM-Signature"); // broken by the rewrite anyway
        msg.saveChanges();
    }

    @Override
    public String getMailetInfo() {
        return "Thusia ForwardAsMask: rewrites From/envelope of mask forwards to the mask address";
    }
}
