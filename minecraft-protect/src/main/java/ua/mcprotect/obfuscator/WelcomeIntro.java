package ua.mcprotect.obfuscator;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.Timer;
import java.awt.AlphaComposite;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.geom.Ellipse2D;
import java.awt.geom.RoundRectangle2D;

/** Minimal, animated first-run welcome screen shown before the Protect workspace. */
final class WelcomeIntro {
    private WelcomeIntro() { }

    static void show(Runnable continueAction) {
        JFrame window = new JFrame("Minecraft Protect");
        window.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        window.setMinimumSize(new Dimension(760, 540));
        window.setSize(900, 620);
        window.setLocationRelativeTo(null);

        WelcomePanel welcome = new WelcomePanel();
        welcome.setContinueAction(() -> {
            window.dispose();
            continueAction.run();
        });
        window.setContentPane(welcome);
        window.getRootPane().registerKeyboardAction(
                (ActionEvent event) -> welcome.continueNow(),
                javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0),
                JPanel.WHEN_IN_FOCUSED_WINDOW);
        window.getRootPane().registerKeyboardAction(
                (ActionEvent event) -> welcome.continueNow(),
                javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_SPACE, 0),
                JPanel.WHEN_IN_FOCUSED_WINDOW);
        window.setVisible(true);
        welcome.start();
    }

    private static final class WelcomePanel extends JPanel {
        private static final long AUTO_CONTINUE_MS = 7_200L;
        private final WelcomeCanvas canvas = new WelcomeCanvas();
        private final StartButton startButton = new StartButton();
        private final Timer animationTimer;
        private final long startedAt = System.nanoTime();
        private Runnable continueAction;
        private boolean continued;

        private WelcomePanel() {
            super(new BorderLayout());
            setBackground(new Color(250, 250, 249));
            setBorder(BorderFactory.createEmptyBorder(0, 0, 28, 0));
            add(canvas, BorderLayout.CENTER);

            JPanel footer = new JPanel(new BorderLayout(0, 11));
            footer.setOpaque(false);
            footer.setBorder(BorderFactory.createEmptyBorder(0, 20, 0, 20));
            startButton.setPreferredSize(new Dimension(190, 48));
            startButton.addActionListener(event -> continueNow());
            footer.add(startButton, BorderLayout.NORTH);

            HintLabel hint = new HintLabel();
            hint.setPreferredSize(new Dimension(220, 20));
            footer.add(hint, BorderLayout.SOUTH);
            add(footer, BorderLayout.SOUTH);

            animationTimer = new Timer(16, event -> {
                long elapsed = elapsedMillis();
                canvas.setElapsed(elapsed);
                startButton.setReveal(Math.max(0f, Math.min(1f, (elapsed - 1_800L) / 650f)));
                if (elapsed >= AUTO_CONTINUE_MS) {
                    continueNow();
                }
            });
        }

        private void start() {
            animationTimer.start();
        }

        private long elapsedMillis() {
            return (System.nanoTime() - startedAt) / 1_000_000L;
        }

        private void setContinueAction(Runnable action) {
            continueAction = action;
        }

        private void continueNow() {
            if (continued) {
                return;
            }
            continued = true;
            animationTimer.stop();
            if (continueAction != null) {
                continueAction.run();
            }
        }
    }

    private static final class WelcomeCanvas extends JPanel {
        private static final Color INK = new Color(26, 31, 37);
        private static final Color MUTED = new Color(123, 130, 138);
        private static final String[] GREETINGS = {"Hello", "Hola", "Bonjour", "Привіт", "Hello"};
        private static final long GREETING_MS = 920L;
        private long elapsed;
        private final Font greetingFont = ProtectGui.greetingFont(85f);
        private final Font sansFont = ProtectGui.greetingFont(17f);

        private WelcomeCanvas() {
            setOpaque(false);
            setPreferredSize(new Dimension(860, 500));
        }

        private void setElapsed(long value) {
            elapsed = value;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);

            int width = getWidth();
            int height = getHeight();
            g.setColor(new Color(250, 250, 249));
            g.fillRect(0, 0, width, height);
            paintSoftLight(g, width, height);
            paintWordmark(g);
            paintGreeting(g, width, height);
            paintWelcomeCopy(g, width, height);
            g.dispose();
        }

        private void paintSoftLight(Graphics2D g, int width, int height) {
            g.setColor(new Color(29, 39, 52, 12));
            g.drawLine(34, 82, width - 34, 82);
        }

        private void paintWordmark(Graphics2D g) {
            int x = 39;
            int y = 30;
            g.setColor(INK);
            g.fill(new RoundRectangle2D.Float(x, y, 34, 34, 11, 11));
            g.setColor(Color.WHITE);
            g.setFont(ProtectGui.interfaceFont(Font.PLAIN, 11f));
            FontMetrics markMetrics = g.getFontMetrics();
            String mark = "MP";
            g.drawString(mark, x + (34 - markMetrics.stringWidth(mark)) / 2, y + 22);

            g.setFont(ProtectGui.interfaceFont(Font.PLAIN, 10f));
            g.setColor(INK);
            g.drawString("MINECRAFT PROTECT", x + 47, y + 15);
            g.setFont(ProtectGui.interfaceFont(Font.PLAIN, 9f));
            g.setColor(MUTED);
            g.drawString("JAR PROTECTION", x + 47, y + 29);

            int rightX = getWidth() - 158;
            g.setColor(new Color(33, 143, 103));
            g.fill(new Ellipse2D.Float(rightX, y + 14, 6, 6));
            g.setColor(MUTED);
            g.setFont(ProtectGui.interfaceFont(Font.PLAIN, 10f));
            g.drawString("LOCAL", rightX + 13, y + 21);
        }

        private void paintGreeting(Graphics2D g, int width, int height) {
            long sequenceTime = Math.max(0L, elapsed - 200L);
            int index = (int) Math.min(GREETINGS.length - 1, sequenceTime / GREETING_MS);
            long local = sequenceTime - index * GREETING_MS;
            String word = GREETINGS[index];

            float alpha = 1f;
            if (index < GREETINGS.length - 1 && local > 760L) {
                alpha = 1f - ease((local - 760L) / 160f);
            }
            float reveal = index == GREETINGS.length - 1 && local > 650L
                    ? 1f
                    : ease(Math.min(1f, local / 650f));

            g.setFont(greetingFont);
            FontMetrics metrics = g.getFontMetrics();
            int textWidth = metrics.stringWidth(word);
            float centerX = width * 0.5f;
            float baseline = height * 0.43f;
            float left = centerX - textWidth / 2f;
            float visibleWidth = textWidth * reveal;

            Graphics2D text = (Graphics2D) g.create();
            text.setComposite(AlphaComposite.SrcOver.derive(Math.max(0f, Math.min(1f, alpha))));
            text.setColor(INK);
            text.clipRect((int) left - 2, 0, (int) visibleWidth + 5, height);
            text.drawString(word, left, baseline);
            text.dispose();

            if (reveal < 0.995f && alpha > 0.2f) {
                float penX = left + visibleWidth;
                float penY = baseline - metrics.getAscent() * 0.22f;
                Graphics2D pen = (Graphics2D) g.create();
                pen.setComposite(AlphaComposite.SrcOver.derive(alpha * (1f - reveal * 0.28f)));
                pen.setColor(new Color(122, 131, 140));
                pen.fill(new Ellipse2D.Float(penX - 2f, penY - 2f, 4f, 4f));
                pen.dispose();
            }
        }

        private void paintWelcomeCopy(Graphics2D g, int width, int height) {
            float alpha = ease(Math.min(1f, Math.max(0f, (elapsed - 1_200L) / 850f)));
            if (alpha <= 0f) {
                return;
            }
            Graphics2D copy = (Graphics2D) g.create();
            copy.setComposite(AlphaComposite.SrcOver.derive(alpha));
            copy.setColor(INK);
            copy.setFont(ProtectGui.greetingFont(24f));
            String title = "Welcome to Minecraft Protect";
            FontMetrics titleMetrics = copy.getFontMetrics();
            copy.drawString(title, (width - titleMetrics.stringWidth(title)) / 2, (int) (height * 0.43f) + 78);

            copy.setColor(MUTED);
            copy.setFont(sansFont);
            String subtitle = "Local obfuscation for Minecraft JARs.";
            FontMetrics subtitleMetrics = copy.getFontMetrics();
            copy.drawString(subtitle, (width - subtitleMetrics.stringWidth(subtitle)) / 2, (int) (height * 0.43f) + 108);
            copy.dispose();
        }

        private static float ease(float value) {
            float x = Math.max(0f, Math.min(1f, value));
            return x * x * (3f - 2f * x);
        }

    }

    private static final class StartButton extends JButton {
        private float reveal;

        private StartButton() {
            setText("Continue");
            setForeground(Color.WHITE);
            setFont(ProtectGui.interfaceFont(Font.PLAIN, 14f));
            setFocusPainted(false);
            setBorderPainted(false);
            setContentAreaFilled(false);
            setOpaque(false);
            setCursor(java.awt.Cursor.getPredefinedCursor(java.awt.Cursor.HAND_CURSOR));
            setToolTipText("Continue to Minecraft Protect (Enter)");
        }

        private void setReveal(float value) {
            reveal = value;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics graphics) {
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            float alpha = 0.35f + reveal * 0.65f;
            g.setComposite(AlphaComposite.SrcOver.derive(alpha));
            Color fill = getModel().isPressed() ? new Color(23, 37, 56)
                    : getModel().isRollover() ? new Color(47, 72, 101) : new Color(32, 48, 67);
            g.setColor(fill);
            g.fill(new RoundRectangle2D.Float(0, 0, getWidth(), getHeight(), 17, 17));
            g.setColor(new Color(255, 255, 255, 28));
            g.draw(new RoundRectangle2D.Float(0.5f, 0.5f, getWidth() - 1f, getHeight() - 1f, 17, 17));
            g.setFont(getFont());
            g.setColor(getForeground());
            FontMetrics metrics = g.getFontMetrics();
            String label = getText();
            int textX = (getWidth() - metrics.stringWidth(label)) / 2;
            int textY = (getHeight() - metrics.getHeight()) / 2 + metrics.getAscent();
            g.drawString(label, textX, textY);
            g.setFont(ProtectGui.interfaceFont(Font.PLAIN, 17f));
            g.drawString("→", getWidth() - 36, textY + 1);
            g.dispose();
        }
    }

    private static final class HintLabel extends JPanel {
        private HintLabel() {
            setOpaque(false);
        }

        @Override
        protected void paintComponent(Graphics graphics) {
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(new Color(132, 139, 147));
            g.setFont(ProtectGui.greetingFont(11f));
            String hint = "Press Enter or Space";
            FontMetrics metrics = g.getFontMetrics();
            g.drawString(hint, (getWidth() - metrics.stringWidth(hint)) / 2, 14);
            g.dispose();
        }
    }
}
