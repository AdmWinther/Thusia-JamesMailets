package com.thusia.mailets;

import java.util.Optional;

import javax.mail.MessagingException;
import javax.mail.internet.MimeMessage;

import org.apache.mailet.Attribute;
import org.apache.mailet.Mail;
import org.apache.mailet.base.GenericMailet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Inbound DMARC: Authentication-Results and backstop (Finding #39).
 *
 * <p>{@link DmarcSmtpHook} refuses non-passing mail during the SMTP session and stores the
 * results of passing mail on it. This mailet turns those results into an
 * {@code Authentication-Results} header.
 *
 * <p>Backstop: mail from outside that carries no results (the hook is not registered, or
 * the mail arrived another way) is evaluated here. Zero trust: anything not accepted (see
 * {@link DmarcEvaluator.Result#accepted()}) is dropped silently, never bounced, since a
 * bounce would go to a possibly forged sender. A drop here means the SMTP hook is not
 * doing its job: check {@code smtpserver.xml}.
 *
 * <p>Skipped: mail from authenticated users, mail created by mailets (e.g. the forwards
 * of {@link ForwardAsMask}) and mail from the loopback address. Not implemented:
 * reporting (rua/ruf).
 *
 * <p>Place it in the {@code transport} processor, before {@code ForwardAsMask}:
 * <pre>
 * &lt;mailet match="RecipientIsLocal" class="com.thusia.mailets.DmarcCheck"&gt;
 *     &lt;authservId&gt;example.com&lt;/authservId&gt;  (required)
 * &lt;/mailet&gt;
 * </pre>
 */
public class DmarcCheck extends GenericMailet {
    private static final Logger LOGGER = LoggerFactory.getLogger(DmarcCheck.class);
    private static final String AR_HEADER = "Authentication-Results";

    private String authservId;
    private DmarcEvaluator evaluator;

    @Override
    public void init() throws MessagingException {
        String id = getInitParameter("authservId");
        if (id == null || id.isBlank()) {
            throw new MessagingException("DmarcCheck: the authservId parameter is required");
        }
        authservId = id.trim();
        evaluator = new DmarcEvaluator();
    }

    @Override
    public void service(Mail mail) throws MessagingException {
        if (isInternal(mail)) {
            return;
        }
        MimeMessage msg = mail.getMessage();

        // Results from DmarcSmtpHook: it only lets accepted mail through.
        Optional<String> fromHook = mail.getAttribute(DmarcSmtpHook.RESULTS)
                .map(Attribute::getValue).map(v -> String.valueOf(v.value()));
        String authResults;
        if (fromHook.isPresent()) {
            authResults = fromHook.get();
        } else {
            String helo = mail.getAttribute(Mail.SMTP_HELO)
                    .map(Attribute::getValue).map(v -> String.valueOf(v.value()))
                    .orElse(mail.getRemoteHost());
            DmarcEvaluator.Result result = evaluator.evaluate(mail.getRemoteAddr(), helo, mail.getMaybeSender(), msg);
            if (!result.accepted()) {
                LOGGER.warn("{} from {}: dropped (backstop; is DmarcSmtpHook registered?)",
                        result, mail.getRemoteAddr());
                mail.setState(Mail.GHOST);
                return;
            }
            authResults = result.authResults();
        }

        // Replace any Authentication-Results claiming to be ours (a sender could forge one).
        String[] existing = msg.getHeader(AR_HEADER);
        if (existing != null) {
            msg.removeHeader(AR_HEADER);
            for (String value : existing) {
                if (!isOurs(value)) {
                    msg.addHeader(AR_HEADER, value);
                }
            }
        }
        msg.addHeader(AR_HEADER, authservId + "; " + authResults);
        msg.saveChanges();
    }

    // Our own and internally generated mail is not checked.
    private boolean isInternal(Mail mail) {
        if (mail.getAttribute(Mail.SMTP_AUTH_USER).isPresent()) {
            return true;
        }
        if (mail.getAttribute(Mail.SENT_BY_MAILET_ATTRIBUTE.getName()).isPresent()) {
            return true;
        }
        String ip = mail.getRemoteAddr();
        return ip == null || ip.startsWith("127.") || ip.equals("::1");
    }

    private boolean isOurs(String arValue) {
        String v = arValue.trim();
        return v.regionMatches(true, 0, authservId, 0, authservId.length())
                && (v.length() == authservId.length() || v.charAt(authservId.length()) == ';'
                    || Character.isWhitespace(v.charAt(authservId.length())));
    }

    @Override
    public String getMailetInfo() {
        return "Thusia DmarcCheck: Authentication-Results from DmarcSmtpHook; drops unauthenticated mail as a backstop";
    }
}
