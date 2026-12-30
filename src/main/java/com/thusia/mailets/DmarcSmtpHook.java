package com.thusia.mailets;

import java.net.InetAddress;
import java.net.InetSocketAddress;

import org.apache.james.protocols.api.ProtocolSession.State;
import org.apache.james.protocols.smtp.SMTPSession;
import org.apache.james.protocols.smtp.hook.HookResult;
import org.apache.james.protocols.smtp.hook.HookReturnCode;
import org.apache.james.smtpserver.JamesMessageHook;
import org.apache.mailet.Attribute;
import org.apache.mailet.AttributeName;
import org.apache.mailet.AttributeValue;
import org.apache.mailet.Mail;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Inbound DMARC check at the end of the SMTP DATA phase (Finding #39), before James
 * answers {@code 250}. Zero trust: only mail whose {@code From:} domain is authenticated is
 * accepted (see {@link DmarcEvaluator.Result#accepted()}).
 *
 * <ul>
 *   <li>{@code pass}, or {@code none} (no DMARC record) with an SPF or DKIM pass aligned with
 *       the {@code From:} domain: accepted; the results are stored on the mail for {@link DmarcCheck},
 *       which adds the {@code Authentication-Results} header.</li>
 *   <li>{@code fail}, or {@code none} without an aligned pass: refused with {@code 550 5.7.1}. The sending server
 *       bounces it to its own user; we never send a bounce to a possibly forged address.</li>
 *   <li>{@code temperror}: {@code 451 4.7.1}, so the sender retries later.</li>
 * </ul>
 *
 * <p>Not checked: authenticated sessions and connections from the loopback address.
 *
 * <p>Register it on the port-25 server only, <b>before</b> {@code CoreCmdHandlerLoader}
 * (whose {@code SendMailHandler} queues the mail and answers {@code 250}):
 * <pre>
 * &lt;handler class="com.thusia.mailets.DmarcSmtpHook"/&gt;
 * </pre>
 */
public class DmarcSmtpHook implements JamesMessageHook {
    private static final Logger LOGGER = LoggerFactory.getLogger(DmarcSmtpHook.class);

    /** Mail attribute holding the Authentication-Results value (without authserv-id). */
    public static final AttributeName RESULTS = AttributeName.of("thusia.dmarc.authResults");

    private final DmarcEvaluator evaluator = new DmarcEvaluator();

    @Override
    public HookResult onMessage(SMTPSession session, Mail mail) {
        if (session.getUsername() != null || isLoopback(session.getRemoteAddress())) {
            return HookResult.DECLINED; // not ours to judge; let the next hook decide
        }
        String ip = session.getRemoteAddress().getAddress().getHostAddress();
        String helo = session.getAttachment(SMTPSession.CURRENT_HELO_NAME, State.Connection).orElse(null);

        DmarcEvaluator.Result result;
        try {
            result = evaluator.evaluate(ip, helo, mail.getMaybeSender(), mail.getMessage());
        } catch (Exception e) {
            LOGGER.warn("DMARC check failed for mail from {}: {}", ip, e.getMessage());
            return tempFail();
        }

        if (result.accepted()) {
            mail.setAttribute(new Attribute(RESULTS, AttributeValue.of(result.authResults())));
            return HookResult.DECLINED; // go on: SendMailHandler queues it and answers 250
        }
        if ("temperror".equals(result.dmarc)) {
            LOGGER.warn("{} from {}: deferred (451)", result, ip);
            return tempFail();
        }
        LOGGER.warn("{} from {}: rejected (550)", result, ip);
        return HookResult.builder()
                .hookReturnCode(HookReturnCode.deny())
                .smtpReturnCode("550")
                .smtpDescription("5.7.1 " + reason(result))
                .build();
    }

    private static String reason(DmarcEvaluator.Result result) {
        if (result.fromDomain == null) {
            return "Message rejected: it must have exactly one valid From: address.";
        }
        if ("none".equals(result.dmarc)) {
            return "Message rejected: " + result.fromDomain + " publishes no DMARC policy, and no SPF"
                    + " or DKIM pass matches the From: domain, so this message cannot be authenticated.";
        }
        return "Message rejected: it failed DMARC authentication for " + result.fromDomain + ".";
    }

    private static HookResult tempFail() {
        return HookResult.builder()
                .hookReturnCode(HookReturnCode.denySoft())
                .smtpReturnCode("451")
                .smtpDescription("4.7.1 Temporary authentication failure, please try again later.")
                .build();
    }

    private static boolean isLoopback(InetSocketAddress remote) {
        InetAddress address = remote == null ? null : remote.getAddress();
        return address == null || address.isLoopbackAddress();
    }
}
