// Envio do link de redefinição de senha.
// Sem RESEND_API_KEY configurada, nenhum e-mail é enviado (o link é gerado no banco
// e expira sozinho; basta configurar a chave para ativar o envio).
export async function sendResetEmail(to, resetUrl) {
  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.MAIL_FROM || "GT Moto Peças <onboarding@resend.dev>";
  if (!apiKey) {
    console.warn("[mail] RESEND_API_KEY não configurada: link de redefinição gerado, mas e-mail NÃO enviado.");
    return false;
  }
  try {
    const resp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from,
        to: [to],
        subject: "GT Moto Peças — redefinir sua senha",
        text: `Você pediu para redefinir a senha do Painel ADM.\n\nAbra este link em até 30 minutos:\n${resetUrl}\n\nSe não foi você, ignore este e-mail: ninguém muda sua senha sem abrir o link.`,
      }),
    });
    if (!resp.ok) {
      console.error("[mail] Resend recusou o envio:", resp.status);
      return false;
    }
    return true;
  } catch (e) {
    console.error("[mail] falha de rede ao enviar:", e.message);
    return false;
  }
}
