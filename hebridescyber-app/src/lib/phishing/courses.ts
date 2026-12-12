// Training courses (design §6.5). Pure.
//
// Our own short courses, written in house, each with a few questions so
// completion can be recorded with a score. The NCSC's "Top Tips for Staff"
// course is not included until its licence and completion tracking are
// checked (OT-61).

export type QuizQuestion = { question: string; options: string[]; answer: number; explain: string };
export type Course = {
  id: string;
  title: string;
  minutes: number;
  summary: string;
  sections: Array<{ heading: string; paragraphs: string[] }>;
  quiz: QuizQuestion[];
  /** Percentage needed to complete. Anyone can try again straight away. */
  passMark: number;
};

export const COURSES: readonly Course[] = [
  {
    id: "spotting-phishing",
    title: "Spotting a phishing email",
    minutes: 6,
    summary: "The everyday signs of a phishing email, and what to do when you see one.",
    sections: [
      {
        heading: "Why it matters",
        paragraphs: [
          "Most cyber attacks on small organisations start with an email. The people sending them are good at it, so anyone can be caught out. The aim isn't to never click: it's to pause, check and report.",
        ],
      },
      {
        heading: "The signs to look for",
        paragraphs: [
          "Urgency or pressure: 'act now', 'your account will be closed', 'payment overdue'.",
          "A sender that doesn't quite fit: a personal address for a company, or a name that doesn't match the address.",
          "Links whose real address (hover over them, or press and hold on a phone) isn't where the email says it goes.",
          "Requests to sign in, open an attachment or pay something you weren't expecting.",
        ],
      },
      {
        heading: "What to do",
        paragraphs: [
          "If something feels off, don't click. Check with the person or company another way, using a number or address you already know.",
          "Report it, using your organisation's report address or button. Reporting quickly protects everyone else who got the same email.",
          "If you've already clicked or typed something in, tell your IT contact straight away. Nobody will be in trouble: the sooner they know, the easier it is to put right.",
        ],
      },
    ],
    quiz: [
      {
        question: "An email says your mailbox is full and you must sign in within an hour. What's the best thing to do?",
        options: ["Sign in from the link quickly", "Ignore it and delete it", "Report it, then check your mailbox the usual way"],
        answer: 2,
        explain: "Reporting it helps protect others, and going to your mailbox the usual way avoids the link entirely.",
      },
      {
        question: "How can you see where a link really goes before clicking it?",
        options: ["Hover over it, or press and hold on a phone", "Read the link text", "You can't"],
        answer: 0,
        explain: "The link text can say anything. The real address shows when you hover or press and hold.",
      },
      {
        question: "You clicked a link and then realised it was suspicious. What now?",
        options: ["Keep quiet and hope it's fine", "Tell your IT contact straight away", "Delete the email so nobody knows"],
        answer: 1,
        explain: "Telling someone quickly is the most useful thing you can do, and nobody will be in trouble for it.",
      },
      {
        question: "Which of these is a common sign of phishing?",
        options: ["A request you were expecting from a known colleague", "Pressure to act urgently", "An email with your name spelled correctly"],
        answer: 1,
        explain: "Urgency is used to stop you pausing to check.",
      },
    ],
    passMark: 75,
  },
  {
    id: "practice-email-refresher",
    title: "A two-minute refresher",
    minutes: 2,
    summary: "A short look at the clues in a practice email, and the one habit that matters most.",
    sections: [
      {
        heading: "You're not alone",
        paragraphs: [
          "Practice emails are designed to be convincing, and lots of people click them. What matters is what you notice next time, and that you report anything that looks off.",
        ],
      },
      {
        heading: "The one habit",
        paragraphs: [
          "Before you click a link or open an attachment you weren't expecting, pause for a moment and ask: was I expecting this, and does the sender's address fit?",
          "If you're not sure, report it. A report that turns out to be nothing is still a good report.",
        ],
      },
    ],
    quiz: [
      {
        question: "You're not sure whether an email is genuine. What should you do?",
        options: ["Click to find out", "Report it", "Forward it to colleagues to ask"],
        answer: 1,
        explain: "Reporting is always the right call, even if it turns out to be genuine.",
      },
      {
        question: "What's the one question to ask before clicking?",
        options: ["Was I expecting this, and does the sender fit?", "Is the logo right?", "Is it polite?"],
        answer: 0,
        explain: "Logos and polite wording are easy to fake. Whether you expected it is the best clue.",
      },
    ],
    passMark: 50,
  },
  {
    id: "phishing-in-depth",
    title: "A closer look at phishing",
    minutes: 12,
    summary: "How phishing emails are put together, the tricks they use, and how to check safely.",
    sections: [
      {
        heading: "How they're built",
        paragraphs: [
          "Phishing emails borrow the look of real messages: a shared document, a delivery note, a password reminder or a message from a manager. The details are chosen to make you act before you think.",
        ],
      },
      {
        heading: "Tricks to know",
        paragraphs: [
          "Look-alike addresses: a letter swapped, an extra word, or a different ending (.co instead of .co.uk).",
          "Display names that say one thing while the address says another.",
          "Sign-in pages that look exactly like the real thing. The address bar is the only reliable clue.",
          "Requests to change bank details or buy gift cards, often 'from' someone senior.",
        ],
      },
      {
        heading: "Checking safely",
        paragraphs: [
          "Go to websites by typing the address or using your own bookmark, never from the email.",
          "Check payment or bank-detail changes by phone, using a number you already have.",
          "Report anything you're unsure of. If you've clicked or typed something in, tell your IT contact straight away.",
        ],
      },
    ],
    quiz: [
      {
        question: "Which address is most likely to be a look-alike of example.co.uk?",
        options: ["mail.example.co.uk", "example-co.uk", "www.example.co.uk"],
        answer: 1,
        explain: "example-co.uk is a different domain entirely; the others are parts of example.co.uk.",
      },
      {
        question: "A senior colleague emails asking you to change a supplier's bank details today. What do you do?",
        options: ["Change them, it's urgent", "Reply to the email to confirm", "Phone them on a number you already have"],
        answer: 2,
        explain: "Replying goes back to whoever sent it. A known phone number reaches the real person.",
      },
      {
        question: "What's the most reliable way to tell a fake sign-in page?",
        options: ["The logo", "The address bar", "The colours"],
        answer: 1,
        explain: "Logos and colours are easy to copy; the real address isn't.",
      },
      {
        question: "You typed your password into a page that now looks wrong. What first?",
        options: ["Tell your IT contact straight away", "Wait and see", "Close the browser and forget it"],
        answer: 0,
        explain: "Changing the password quickly stops it being used. Nobody will be in trouble for telling them.",
      },
      {
        question: "Is a report that turns out to be a genuine email a wasted report?",
        options: ["Yes", "No"],
        answer: 1,
        explain: "No. Checking is the right habit, and it costs very little.",
      },
    ],
    passMark: 80,
  },
];

export function courseById(id: string | null | undefined): Course | null {
  return COURSES.find((c) => c.id === id) ?? null;
}

/** The course without the answers, for the browser. */
export function clientCourse(c: Course) {
  return {
    id: c.id,
    title: c.title,
    minutes: c.minutes,
    summary: c.summary,
    sections: c.sections,
    passMark: c.passMark,
    quiz: c.quiz.map((q) => ({ question: q.question, options: q.options })),
  };
}

export type QuizResult = { score: number; passed: boolean; explanations: Array<{ correct: boolean; explain: string }> };

export function scoreQuiz(course: Course, answers: readonly unknown[]): QuizResult {
  const explanations = course.quiz.map((q, i) => ({ correct: answers[i] === q.answer, explain: q.explain }));
  const correct = explanations.filter((e) => e.correct).length;
  const score = course.quiz.length ? Math.round((correct / course.quiz.length) * 100) : 100;
  return { score, passed: score >= course.passMark, explanations };
}
