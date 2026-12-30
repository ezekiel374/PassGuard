
"""
PassGuard Week 4Passphrase Generator and Web UI
Reusing existing Week 1, Week 2 and Week 3 functions.
"""

import streamlit as st

from PassGuard import evaluate_password, check_breach
from passphrase import generate_passphrase


# PAGE CONFIGURATION

st.set_page_config(
    page_title="PassGuard Security Checker",
    page_icon="🔐",
    layout="centered"
)


# APPLICATION HEADING

st.title("🔐 PassGuard Security Checker")

st.write(
    "Evaluate password strength, entropy, predictable "
    "patterns and known data breaches."
)

st.info(
    "Passwords are processed in application memory "
    "and are not written to files or application logs."
)

# PASSPHRASE GENERATOR

st.subheader("Secure Passphrase Generator")

word_count = st.number_input(
    "Number of words",
    min_value=3,
    max_value=12,
    value=4,
    step=1
)

separator = st.selectbox(
    "Choose a separator",
    options=["-", "@", "_", ".", "!"]
)


if st.button("Generate Passphrase"):

    generated = generate_passphrase(
        word_count=int(word_count),
        separator=separator
    )

    # I am seting the input value before the password
    # widget is created on the next application run.

    st.session_state["password_input"] = generated

    st.session_state["generated_message"] = True

    st.rerun()


if st.session_state.get("generated_message", False):

    st.success(
        "Passphrase generated successfully. "
        "It has been placed in the masked input field."
    )

    st.session_state["generated_message"] = False


# MY PASSWORD INPUT

st.subheader("Password Security Assessment")

password = st.text_input(
    "Enter a password to evaluate",
    type="password",
    key="password_input"
)


# SECURITY ASSESSMENT

if st.button("Check Password Security"):

    if not password:

        st.warning(
            "Please enter a password before checking."
        )

    else:

        # here is my existing Week 1 and Week 2 functions.
        result = evaluate_password(password)

        # also here is existing Week 3 function.
        breach_result = check_breach(password)


        st.divider()

        st.header("Security Assessment Results")


        # PASSWORD STRENGTH

        st.subheader("Password Strength")

        st.write(f"Score: {result['score']}/5")

        st.write(f"Rating: {result['strength']}")


        # ENTROPY

        st.subheader("Estimated Entropy")

        st.write(f"{result['entropy']} bits")


        # COMMON PASSWORD DETECTION

        st.subheader("Common Password Check")

        if result["common"]:

            st.warning(
                "Match found in the local common-password list."
            )

        else:

            st.success(
                "No match found in the local common-password list."
            )


        # PREDICTABLE PATTERNS

        st.subheader("Predictable Pattern Detection")

        if result["patterns"]:

            for pattern in result["patterns"]:

                st.write(f"- {pattern}")

        else:

            st.success(
                "No supported predictable patterns detected."
            )


        # HIBP BREACH CHECK

        st.subheader("Known Data Breach Check")

        if not breach_result["checked"]:

            st.warning(
                "The online breach check could not be completed."
            )

            st.write(breach_result["error"])

        elif breach_result["count"] > 0:

            st.error("BREACHED")

            st.write(
                f"Known breach count: {breach_result['count']}"
            )

        else:

            st.success(
                "No matching password hash was found."
            )

            st.write("Known breach count: 0")


        # IMPROVEMENT RECOMMENDATIONS

        st.subheader("Improvement Recommendations")

        if result["tips"]:

            for number, tip in enumerate(
                result["tips"],
                start=1
            ):

                st.write(f"{number}. {tip}")

        else:

            st.success(
                "All five original password checks passed."
            )


        st.divider()

        st.caption(
            "Passwords are not printed to the application terminal "
            "or written to password files."
        )
