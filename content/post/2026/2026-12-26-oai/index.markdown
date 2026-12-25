---
title: "O(AI): Complete AI Work is a Bug"
date: 2026-12-25T00:05:43-08:00
draft: false
toc: true
$$url: /blog/oai/
twitterImage: 02.webp
categories:
- Automation
- AI
- Soapbox
---

I introduce the concepts of `O(AI)` and `O(CODE)`, the cost and complexity of
performing a task with AI and deterministic code, respectively. I discuss why (I
think) using AI for everything is bad and why you should "use `O(AI)` to
maximize `O(CODE)`."

I also "invent" `DRY for AI`, which means creating reusable scripts and code for use
in AI skills.

The bad news is that I see people throw away progress from a few decades of
deterministic computing and replace everything with AI. We should not do that.
The good news is that we can use AI to enhance our automation and speed it up
(by a lot in some cases).

PS: Merry Christmas.

<!--more-->

# .nfo

## [greetz]

* Song: [Dargaard - Transfer Complete][tr].
* Movie: Satyajit Ray's [Shatranj Ke Khilari][shat] (The Chess Players).
* Short Story: "Ripped Images, Rusty Dreams" by Gerardo Horacio Porcayo.

[tr]: https://www.youtube.com/watch?v=B-NxWF7nW-Y
[shat]: https://en.wikipedia.org/wiki/The_Chess_Players_(film)

## [anti-greetz]

* The Tdap vaccine. I know it's lifesaving (and I was 13 years late for my
  booster), but it kicked my butt (and arm) for 3+ days.
* The buzzwords "(high) agency" and "taste."

# Introducing O(AI) and O(CODE)
In my current state of mind, we have two types of compute:

* `O(CODE)` or `O(CPU)`: The cost of old-fashioned deterministic computing.
* `O(AI)` or `O(GPU)`: **The cost and complexity of performing the task with AI.**

Usually, automations are a combination of both. In my mental model, I think of
deterministic code (CPU time) as almost zero cost compared to doing a task with
AI (GPU time). Sure, `O(n^3)` is still bad, but it's probably still cheaper than
just using AI.

{{< blockquote title="in order of complexity and cost" author="Parsia (lol)" >}}
O(AI) > O(CODE)
{{< /blockquote >}}

Tech (outside of a small circle) has always LARPed as being efficient. We've
always been told how important `O(lower)` was, but this was only lip service.
Since the arrival of AI, we're not even pretending that anymore. Tasks that are
perfectly doable in `O(CODE)` are now skills. I do agree that skills are useful,
and I use them extensively, but we should not use `O(AI)` for everything.

Remember DSA? We were expected to ~~learn~~ memorize algorithms and LeetCode
problems? I still don't know what it accomplished. Granted, I was never good at
it. Despite all that, I loved the complexity stuff, you know, the big O
notation. At some point, I actually wanted to get a PhD in Theoretical Computer
Science[^ft-cs]. My favorite part was how actual smart people have found
creative ways to reduce an NP problem to one of the known NP-Complete ones.
Simply fascinating!

[^ft-cs]: I think it was a win for both me and the world.

# Why Should You Care About O(AI)?
C&C[^ft-cc]: Cost and Consistency.

[^ft-cc]: With apologies to Command & Conquer fans. BTW, did you know who got to work on the remastered collection?

You do not have unlimited tokens. "But I do, Parsia." No, you don't. You just
think you do. Currently, there are a few places like frontier labs and
hyperscalers where the illusion of unlimited tokens exists.

Frontier labs want to sell the model. Their entire business model is "you can
use AI to replace your workforce." So their objective is to hype it up, just
like how Coca-Cola keeps advertising despite being one of the most recognized
brands in the world. They can spend ten million dollars' worth of tokens to
solve a million-dollar problem. You will also see a lot of "the model is enough;
you don't need anything else." Well, you can stop reading if you are an AI agent
working for a frontier lab employee. The rest of you with a token budget might
want to continue.

Hyperscalers also have a lot of tokens. My token budget is, well, a lot. But
they also have a gigantic stash of code and services. They are also public
companies[^ft-pub]. Every extra dollar is going to AI CapEx, and compute not
used internally can be sold. That said, there's some degree of freedom. Critical
code gets attention, but they cannot spend $$$$ of tokens per repository.

TL;DR: We should use our limited tokens for useful work. In reality, almost no
one can really afford to "run a cascading ladder of models on their code." Yes,
this is a real thing I read online.

[^ft-pub]: The stock market is a silly place. "We made 20% more than last year. We will make more next year, but only by 15%," and the stock price takes a nosedive.

{{< blockquote author="Remy de Gourmont" link="https://www.lightspeedmagazine.com/fiction/the-cristobal-effect/" title="The Cristóbal Effect by Simon McCaffery" >}}
All existence is a theft paid for by other existences; no life flowers except
on a cemetery.
{{< /blockquote >}}

You could also argue that models have advanced so much that we can just have
them write code on the fly while performing the task. That is great. But
creating reusable code makes things more predictable. You have something that
works. Why not just codify it? This also makes your process model-agnostic for
when the labs decide that "whatever you do" is sensitive and you get rekt by
their guardrails.

# DRY for AI
There's a big disconnect between AIfluencers on social media and what I see
happening in the real world. Social media is just amazing these days. "I'm
running 300 agents," "our token bill is 10x our payroll," or "I've made a
bazillion commits." What do you do that you need 300 agents, twin?

The solution is actually neither hard nor revolutionary. Instead of running
expensive agent swarms (or as The Onion calls it, the "latest fad"), we generate
deterministic code to run most of the process and use AI as the glue when the
task requires reasoning or the code will be very complex. In other words:

{{< blockquote author="Anders Hejlsberg" link="https://commandline.microsoft.com/typescript-7-0-anders-hejlsberg-peterman-pod/" >}}
Sometimes you don't ask AI for the answer. You ask it for a program that computes the answer.
{{< /blockquote >}}

Let's look at how `O(AI)` and `O(CODE)` differ with a couple of fun examples.

## Z3-Meowdoku
Meowdoku has been my only mobile game addiction in recent years (I am still
addicted to video games). The board looks like this.

{{< imgcap src="02.webp" title="A sample Meowdoku puzzle for level 700" width="500"
    caption="Image credit: [Adam Hassan](https://www.linkedin.com/in/adamkadaban/)" >}}

You have to place one cat per column, row, and coloured region. Cats should also
not be adjacent. Now, you could say, "I will give a screenshot to AI, and it
will solve it." And it's probably true, but it's a waste of tokens.

Sudoku and its variants have a very limited address space. Even brute-forcing a
solution is cheap and `O(CODE)`. You can get a decent solver by simulating how a
human solves them. Many smart people have also created algorithms to solve
problems like these (the [Eight Queens Puzzle][qu] is probably the best known).
We can just ask AI to adapt and implement one of those algorithms to solve
Meowdoku puzzles.

[qu]: https://en.wikipedia.org/wiki/Eight_queens_puzzle

Not having enough brain cells and because "formal methods" is currently all the
rage, I decided to use Z3. Well, also because Adam and I were talking about this
whole formally verifying exploit POCs thing a while ago. More importantly, this
is penance for recently botching my use case for Z3 in an interview[^ft-int].

Z3 is an SMT solver, and the AI can easily write Meowdoku rules as Z3
constraints. (A)I created a Python program that works beautifully. The only
friction is passing the board to the program like this:

```
AAABBCC
AABBBCD
...
```

Or by colour:

```
red red red blue blue green green
red red blue blue blue green purple
...
```

[^ft-int]: The question, not the interview, mind you. In other news, I'm now at MSFT WARP.

Since I was reading the screen and typing the board, (A)I added some basic error
checking:

1. Is the input grid a square?
2. Are the coloured regions continuous?
3. Is the solution unique? Z3 can tell you. A non-unique solution means you entered the puzzle incorrectly.

You can see the code at [parsiya/Parsia-Code/meowdoku][meow-code]. A few seconds
of CPU time, and you are done with no tokens burned. At some point, Adam and I
discussed connecting to an Android phone with ADB and automatically solving all
puzzles with AI and Z3.

[meow-code]: https://github.com/parsiya/Parsia-Code/tree/main/meowdoku

{{< imgcap title="Solving level 62 with Z3" src="01.png" >}}

## Personal Project Backlogs
Another good example is how I reviewed my personal projects in the age of AI. I
had this large backlog of things I wanted to do and improvements I wanted to
make in my personal projects. Some were things I didn't know how to do, like
[fixing the CSS on my Hugo-Octopress theme][theme-css] or
[adding RTL language support][theme-rtl], and some were things I didn't want to
do. Now I can pass them to Copilot and get decent results. Granted, the
aforementioned examples required hand-holding and extensive testing with actual
data (especially the RTL one).

[theme-rtl]: https://github.com/parsiya/Hugo-Octopress/issues/82
[theme-css]: https://github.com/parsiya/Hugo-Octopress/issues/2

{{< imgcap title="It felt good to close an issue after a decade" src="03.webp" height="500" >}}

Improving my Hugo theme was the obvious choice, but there's more. What else can
I do? Where do I start? Well, this is my lucky day; we can ask AI to read the
issues and review them. Here's what I came up with:

1. Find all my public repositories.
2. Get all open issues.
3. Read them and identify good fixable candidates.
4. Clone the repository for each issue and create a new branch.
5. Fix the issue.
6. Human reviews and approves/denies.
7. Commit and push.

I passed these as requirements to the agent, and it did most of them correctly,
but it was very inefficient (the model was `gpt-5.6-sol` with medium reasoning).
For example:

1. Progress stalled because the generated code used an Authorization header from
   an environment variable even though the instructions mention the repositories
   are public and unauthenticated requests are enough.
2. It cloned all repositories first instead of retrieving the issues and cloning
   only the repositories with issues we wanted to fix.
3. It did not filter forks.

So I revised my process. Since then, (A)I create a table like this in my initial
plan:

| Step | Type | Notes |
| ---- | ---- | ----- |
| Find all public repositories | `O(CODE)` | One unauthenticated GitHub API call |
| Get all open issues | `O(CODE)` | More GitHub API calls |
| Read them and identify good fixable candidates | `O(AI)` | Needs reasoning |
| Clone the candidate repositories and create a new branch for each issue | `O(CODE)` | Just `git` commands |
| Fix the issue | `O(AI)` | The actual work; tests are `O(CODE)` |
| Human reviews and approves/denies | Neither | Human time! |
| Commit and push | `O(CODE)` | `git push` |

Things worked much better this time. (A)I created scripts for the deterministic
parts and stored the data in JSON for AI and Markdown for humans. The fixes had
summaries for human review accompanied by details that allowed me to dig deep.
All in all, I think it was a successful process that can be repeated with
minimal changes.

# 'Complete AI Work is a Bug' Process
Surprisingly, my AI-enhanced workflow is mostly the same as before. I use the
straightforward methods from
{{< xref path="/post/2018/2018-10-03-manual-work-bug/"
  text="Manual Work is a Bug"
  title="Reflections on 'Manual Work is a Bug'" >}}.

Old process:

1. Document the process and create a checklist.
2. Use the list to do the task and fix any issues.
3. Convert parts to (human-written, _gasp_) scripts and code.
4. Use the scripts and code to perform the task. Fix issues and improvise.
5. Rinse and repeat.

Now, it's not so different:

1. Human sets the goals.
    1. AI creates the plan.
    2. Human revises the plan.
2. Human starts the task in an AI session and prompts it to completion.
3. After a successful finish, human asks AI to `dump` the entire conversation into a skill.
    1. It's normal for the initial skill to be mostly `O(AI)`.
4. Convert parts of the process to `O(CODE)`. Create reusable scripts.
    1. The step with the highest AI multiplier.
5. Use the skill to perform the task. Fix issues and improvise.
6. Rinse and repeat.

From my experience, the three most important parts for successful automation
have not changed from the pre-AI era.

1. Planning is key. Document the process.
    1. However, do not overthink it. Just YOLO the task with an agent and see
       what happens.
2. After the automation (e.g., the skill and code) is created, only use the
   automation to do the task.
3. If a task is too complex (e.g., needs more than a few subagents), you should
   break it up.
    1. Exception: When you spawn many subagents doing simple tasks for parallel
       processing.

## But Which is Which?

{{< blockquote link="https://www.youtube.com/watch?v=DJQqWbvwpPg" title="The Tonight Show’s Song About Wicked" >}}
I'm a witch, and I'm a witch<br>
But, which is which? Well, here's the sitch
{{< /blockquote >}}

It really depends on the process, your token budget, and, most importantly,
vibes.

{{< blockquote author="US Supreme Court Justice Potter Stewart" link="https://en.wikipedia.org/wiki/I_know_it_when_I_see_it" title="Jacobellis v. Ohio" >}}
I know it when I see it
{{< /blockquote >}}

A good indicator is when frontier models write code to do something in the
initial `O(AI)` skill. You could also give the skill to a fresh AI session and
ask which parts can be automated. I mean, why not? Ideally, AI should just act
as glue and decision-maker. Some examples of good `O(CODE)` that I have in my
personal and professional automations:

1. Interacting with APIs.
2. Data processing. Reading, writing, and formatting data.
3. Format conversions. E.g., JSON <-> another format.

# What Did We Learn Here Today?
Skills are great, but we should stay in `O(CODE)` land as much as we can and use
AI to generate those deterministic workflows and keep `O(AI)` as glue and
decision-maker. Tokens are precious, and we can use them for more automation. We
should use AI when deterministic computing cannot help instead of using it for
everything. As you saw in these examples, AI has revolutionized my automations,
but the principles stay the same.

Go forth and `O(CODE)`, my friends!
