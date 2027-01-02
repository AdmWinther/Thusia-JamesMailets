package com.thusia.mailets;

import java.util.Locale;

import javax.mail.Address;
import javax.mail.MessagingException;
import javax.mail.internet.AddressException;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;

import org.apache.james.core.MaybeSender;
import org.apache.james.protocols.smtp.SMTPSession;
import org.apache.james.protocols.smtp.hook.HookResult;
import org.apache.james.protocols.smtp.hook.HookReturnCode;
import org.apache.james.smtpserver.JamesMessageHook;
import org.apache.mailet.Mail;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Logged-in users may only send as themselves (Finding #40).
 *
 * <p>At the end of the SMTP DATA phase, before James answers {@code 250}, mail from an
 * authenticated session is refused with {@code 550 5.7.1} unless all of these are the
 * logged-in address (compared case-insensitively):
 * <ul>
 *   <li>the {@code From:} header, which must hold exactly one address;</li>
 *   <li>the {@code Sender:} header, if present;</li>
 *   <li>the envelope sender ({@code MAIL FROM}), unless it is the null sender.</li>
 * </ul>
 * Without this, a user could send as {@code admin@}, {@code noreply@} or another user's
 * mask, and the relay would DKIM-sign it for our domain, so it would pass DMARC.
 *
 * <p>Unauthenticated sessions (inbound mail on port 25) are not touched; {@link DmarcSmtpHook}
 * handles those. Mail created inside James (e.g. {@link ForwardAsMask}'s forwards) never
 * passes through an SMTP hook.
 *
 * <p>Register it on <b>every</b> SMTP server (25, 465, 587), before
 * {@code CoreCmdHandlerLoader}. Port 25 needs it too: it accepts a login even though it
 * does not announce AUTH.
 * <pre>
 * &lt;handler class="com.thusia.mailets.FromHeaderHook"/&gt;
 * </pre>
 */
public class FromHeaderHook implements JamesMessageHook {
    private static final Logger LOGGER = LoggerFactory.getLogger(FromHeaderHook.class);

    @Override
    public HookResult onMessage(SMTPSession session, Mail mail) {
        if (session.getUsername() == null) {
            return HookResult.DECLINED; // not logged in: inbound mail, not ours to judge
        }
        String user = session.getUsername().asString().toLowerCase(Locale.ROOT);

        String problem;
        try {
            problem = check(user, mail.getMaybeSender(), mail.getMessage());
        } catch (Exception e) {
            problem = "the message headers could not be read";
        }
        if (problem == null) {
            return HookResult.DECLINED; // go on: SendMailHandler queues it and answers 250
        }
        LOGGER.warn("Logged-in user {} tried to send with {}: rejected (550)", user, problem);
        return HookResult.builder()
                .hookReturnCode(HookReturnCode.deny())
                .smtpReturnCode("550")
                .smtpDescription("5.7.1 Message rejected: you are logged in as " + user
                        + " and may only send as that address (" + problem + ").")
                .build();
    }

    /** Returns null if the mail is sent as the user, otherwise what is wrong. */
    private static String check(String user, MaybeSender envelope, MimeMessage msg) throws MessagingException {
        if (envelope.asOptional().isPresent() && !user.equalsIgnoreCase(envelope.get().asString())) {
            return "envelope sender " + envelope.asString();
        }

        String[] from = msg.getHeader("From");
        if (from == null || from.length != 1) {
            return "no single From: header";
        }
        String fromAddress = singleAddress(from[0]);
        if (fromAddress == null) {
            return "an invalid or multi-address From: header";
        }
        if (!user.equalsIgnoreCase(fromAddress)) {
            return "From: " + fromAddress;
        }

        String[] sender = msg.getHeader("Sender");
        if (sender != null) {
            if (sender.length != 1) {
                return "more than one Sender: header";
            }
            String senderAddress = singleAddress(sender[0]);
            if (senderAddress == null || !user.equalsIgnoreCase(senderAddress)) {
                return "Sender: " + (senderAddress == null ? "(invalid)" : senderAddress);
            }
        }
        return null;
    }

    // The one address in a header value, or null if it holds none, several or an invalid one.
    private static String singleAddress(String headerValue) {
        try {
            Address[] addresses = InternetAddress.parseHeader(headerValue, true);
            if (addresses.length != 1 || !(addresses[0] instanceof InternetAddress)) {
                return null;
            }
            String address = ((InternetAddress) addresses[0]).getAddress();
            return address == null || address.isBlank() ? null : address.trim();
        } catch (AddressException e) {
            return null;
        }
    }
}
